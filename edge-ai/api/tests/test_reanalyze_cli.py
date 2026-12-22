"""Skipped incidents: one representative per pattern is requeued, its analysis copied."""

import contextlib
import io
import json
import os
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import identity, reanalyze_cli
from app.integrations import db

NOW = datetime.now(UTC)


def skipped(why="skipped_daily_limit"):
    return {"attack_type": "analysis_skipped", "recommended_action": {"action_type": "none"},
            "execution_provenance": {"execution": why}}


def modelled(name):
    return {"attack_type": name, "severity": "high", "confidence": 0.8,
            "recommended_action": {"action_type": "temporary_ip_block", "duration_seconds": 900, "target": "source_ip"},
            "execution_provenance": {"execution": "model", "returned_model": "m"}}


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test DB not configured")
class Reanalyze(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        p = patch.object(db.settings, "database_url", dsn)
        p.start()
        self.addCleanup(p.stop)
        await db.init_schema()
        await identity.init_schema()
        rows = [  # alert_id, pattern (reason, ip), analysis
            ("burst-1", ("scan", "1.1.1.1"), skipped()),
            ("burst-2", ("scan", "1.1.1.1"), skipped()),
            ("burst-3", ("scan", "1.1.1.1"), skipped("timeout")),
            ("lone", ("brute", "2.2.2.2"), skipped("lost_from_queue")),
            ("known-old", ("probe", "3.3.3.3"), modelled("Probe")),
            ("known-skipped", ("probe", "3.3.3.3"), skipped()),
            ("fine", ("other", "4.4.4.4"), modelled("Other")),
        ]
        async with await db._connect() as conn:
            await conn.execute("TRUNCATE incidents, decisions, edgeguard_auth_audit CASCADE")
            for i, (alert_id, (reason, ip), analysis) in enumerate(rows):
                await conn.execute(
                    """INSERT INTO incidents(alert_id,source,kind,severity,reason,source_ip,event,
                         created_at,queued_at,analysis,analyzed_at)
                       VALUES (%s,'suricata','alert','high',%s,%s,'{}',%s,%s,%s,%s)""",
                    (alert_id, reason, ip, NOW - timedelta(days=3, minutes=-i), NOW - timedelta(days=3),
                     json.dumps(analysis), NOW - timedelta(days=3)))
                await conn.execute(
                    "INSERT INTO decisions(incident_alert_id,action,status,policy_verdict) VALUES (%s,'none','rejected','deny')",
                    (alert_id,))
            await conn.commit()

    async def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            await reanalyze_cli.main(list(argv))
        return out.getvalue()

    async def state(self):
        async with await db._connect() as conn:
            cur = await conn.execute("SELECT alert_id, analysis, queued_at FROM incidents")
            return {a: (an, q) for a, an, q in await cur.fetchall()}

    async def test_requeue_one_per_pattern_then_copy_and_uncopy(self):
        before = await self.state()
        text = await self.run_cli("preview")
        self.assertIn("2 patterns need a representative", text)
        self.assertEqual(await self.state(), before)

        self.assertIn("Queued 2", await self.run_cli("requeue", "--groups", "10", "--by", "t"))
        after = await self.state()
        self.assertEqual(after["burst-3"], (None, None))   # newest of the burst
        self.assertEqual(after["lone"], (None, None))
        for unchanged in ("burst-1", "burst-2", "known-old", "known-skipped", "fine"):
            self.assertEqual(after[unchanged], before[unchanged])
        # requeue again while they wait: nothing more
        self.assertIn("Queued 0", await self.run_cli("requeue", "--groups", "10", "--by", "t"))
        self.assertEqual({p["event_id"] for p in await db.list_unqueued()}, {"burst-3", "lone"})

        # the worker answers the burst representative only
        analysis = modelled("Scan")
        analysis["execution_provenance"]["execution"] = "model"
        await db.set_analysis("burst-3", analysis)
        text = await self.run_cli("copy", "--by", "t")
        self.assertIn("Copied analyses to 3 incidents", text)
        after = await self.state()
        for alert_id, source in (("burst-1", "burst-3"), ("burst-2", "burst-3"), ("known-skipped", "known-old")):
            copied = after[alert_id][0]
            prov = copied["execution_provenance"]
            self.assertEqual(prov["execution"], "copied_from_representative")
            self.assertEqual(prov["representative_alert_id"], source)
            self.assertEqual(prov["previous_execution"], "skipped_daily_limit")
        self.assertEqual(after["burst-1"][0]["attack_type"], "Scan")
        self.assertEqual(after["lone"], (None, None))      # still waiting, nothing to copy
        self.assertEqual(after["fine"], before["fine"])
        self.assertEqual(await db.list_analyzed_without_decision(), [])  # no new approval requests

        batch = text.split("uncopy ")[1].split()[0]
        self.assertIn("from 3 incidents", await self.run_cli("uncopy", batch, "--by", "t"))
        self.assertEqual((await self.state())["burst-1"][0]["execution_provenance"]["execution"], "skipped_daily_limit")


    async def test_auto_copy_fills_bad_answers_but_leaves_tool_daily_limit_for_requeue(self):
        async with await db._connect() as conn:
            for alert_id, source, why in (("tool-limit", "trivy", "skipped_daily_limit"), ("tool-bad", "trivy", "invalid_answer"),
                                          ("tool-model", "trivy", None)):
                analysis = modelled("CVE") if why is None else skipped(why)
                await conn.execute(
                    """INSERT INTO incidents(alert_id,source,kind,severity,reason,source_ip,event,created_at,queued_at,analysis,analyzed_at)
                       VALUES (%s,%s,'cve','high','CVE-1','', '{}',%s,%s,%s,%s)""",
                    (alert_id, source, NOW, NOW, json.dumps(analysis), NOW))
            await conn.commit()
        self.assertEqual(await reanalyze_cli.auto_copy(), 2)  # tool-bad and known-skipped
        after = await self.state()
        self.assertEqual(after["tool-bad"][0]["execution_provenance"]["execution"], "copied_from_representative")
        self.assertEqual(after["known-skipped"][0]["execution_provenance"]["execution"], "copied_from_representative")
        self.assertEqual(after["tool-limit"][0]["execution_provenance"]["execution"], "skipped_daily_limit")
        self.assertEqual(after["burst-1"][0]["execution_provenance"]["execution"], "skipped_daily_limit")  # no representative yet
        self.assertEqual(await reanalyze_cli.auto_copy(), 0)
        async with await db._connect() as conn:
            rows = await (await conn.execute(
                "SELECT username, detail->>'via' FROM edgeguard_auth_audit WHERE event='reanalyze_copy'")).fetchall()
        self.assertEqual(rows, [(reanalyze_cli.AUTO_BY, "watcher")])  # an empty run leaves no audit row


if __name__ == "__main__":
    unittest.main()
