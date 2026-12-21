import contextlib
import io
import os
import unittest
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from app import expire_cli, identity
from app.integrations import db

NOW = datetime.now(UTC)


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test DB not configured")
class ExpireOldRequests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        p = patch.object(db.settings, "database_url", dsn)
        p.start()
        self.addCleanup(p.stop)
        await db.init_schema()
        await identity.init_schema()
        rows = [
            ("old-block", 48, "temporary_ip_block", "pending_approval", 1),
            ("old-limit", 30, "rate_limit", "pending_approval", 1),
            ("new", 1, "rate_limit", "pending_approval", 1),
            ("done", 48, "temporary_ip_block", "executed", 1),
            ("judged", 48, "temporary_ip_block", "rejected", 1),
            ("isolate", 48, "isolate_host", "awaiting_second_approval", 2),
            ("isolate2", 48, "isolate_host", "pending_approval", 2),
        ]
        async with await db._connect() as conn:
            await conn.execute("TRUNCATE decisions, edgeguard_auth_audit CASCADE")
            for name, age, action, status, approvals in rows:
                await conn.execute(
                    """INSERT INTO decisions(incident_alert_id,created_at,action,status,
                         required_approvals,policy_verdict,result) VALUES (%s,%s,%s,%s,%s,'x','keep')""",
                    (name, NOW - timedelta(hours=age), action, status, approvals))
            await conn.commit()

    async def state(self):
        async with await db._connect() as conn:
            cur = await conn.execute("SELECT incident_alert_id,status,result FROM decisions")
            return {n: (s, r) for n, s, r in await cur.fetchall()}

    async def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            await expire_cli.main(list(argv))
        return out.getvalue()

    async def test_preview_apply_undo(self):
        before = await self.state()
        text = await self.run_cli("preview")
        self.assertIn("Would expire 2 requests", text)
        self.assertEqual(await self.state(), before)

        args = text.split("expire_cli apply ")[1].split()
        args[-1] = "tester"
        out = await self.run_cli("apply", *args)
        after = await self.state()
        self.assertEqual({n for n, (s, _) in after.items() if s == "expired"}, {"old-block", "old-limit"})
        for name in ("new", "done", "judged", "isolate", "isolate2"):
            self.assertEqual(after[name], before[name])

        batch = out.split("undo ")[1].split()[0]
        self.assertIn("Reopened 2", await self.run_cli("undo", batch, "--by", "tester"))
        self.assertEqual({n: s for n, (s, _) in (await self.state()).items()}, {n: s for n, (s, _) in before.items()})
        async with await db._connect() as conn:
            cur = await conn.execute("SELECT event FROM edgeguard_auth_audit ORDER BY id")
            self.assertEqual([r[0] for r in await cur.fetchall()], ["expire_decisions", "unexpire_decisions"])

    async def test_wrong_count_or_recent_cutoff_changes_nothing(self):
        before = await self.state()
        day = (NOW - timedelta(hours=24)).isoformat()
        for cutoff, count in ((day, "3"), (NOW.isoformat(), "3"), ("2026-01-01T00:00:00", "0")):
            with self.assertRaises(SystemExit):
                await self.run_cli("apply", "--before", cutoff, "--expect", count, "--by", "t")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            await self.run_cli("preview", "--hours", "1")
        self.assertEqual(await self.state(), before)
