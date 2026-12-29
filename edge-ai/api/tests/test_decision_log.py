"""The hash chain of approvals and blocks: what is recorded, and which tampering is found."""

import asyncio
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import decision_log
from app.integrations import db

OFF = "SET session_replication_role = replica;"  # what somebody with full SQL access can do


class Known(unittest.TestCase):
    def test_parse(self):
        a, b = "a" * 64, "b" * 64
        self.assertEqual(decision_log.parse_known(f"3 {a} 2026-12-30T00:20\n\n5 {b}\n"), {3: a, 5: b})
        for bad in ("x", f"3 {a[:-1]}", f"3 {a}\n3 {b}"):
            with self.assertRaises(ValueError):
                decision_log.parse_known(bad)


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test DB not configured")
class Chain(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        p = patch.object(db.settings, "database_url", dsn)
        p.start()
        self.addCleanup(p.stop)
        await db.init_schema()
        await self.sql("DROP TABLE IF EXISTS decision_log; DROP TRIGGER IF EXISTS decision_log_change ON decisions; "
                       "TRUNCATE incidents, decisions CASCADE; "
                       "INSERT INTO decisions(action,policy_verdict,status) VALUES "
                       "('temporary_ip_block','approve','executed'),('none','deny','rejected')")
        await decision_log.init_schema()
        await decision_log.init_schema()  # a restart adds nothing

    async def asyncTearDown(self):
        await self.sql("DROP TABLE IF EXISTS decision_log; DROP TRIGGER IF EXISTS decision_log_change ON decisions; "
                       "TRUNCATE decisions CASCADE")

    async def sql(self, text):
        async with await db._connect() as conn:
            cur = await conn.execute(text)
            rows = await cur.fetchall() if cur.description else []
            await conn.commit()
            return rows

    async def make(self, verdict="pending_approval", status="pending_approval"):
        return await db.create_decision("a", "temporary_ip_block", "203.0.113.9", 900, 0.7, "high", verdict,
                                        "เหตุผล \"x\" \\ é", [{"check": "a", "ok": True}], status)

    async def ops(self):
        return [r[0] for r in await self.sql("SELECT entry::jsonb->>'op' FROM decision_log ORDER BY seq")]

    async def problems(self, known=None):
        result = await decision_log.verify(known)
        self.assertEqual(result["ok"], not result["problems"])
        return " | ".join(result["problems"])

    async def test_normal_life_is_recorded_and_verifies(self):
        self.assertEqual(await self.ops(), ["baseline"])  # the refused one is left out
        n = await self.make()
        self.assertTrue(await db.add_approval(n, {"user_id": "u1", "username": "somchai"}, "pending_approval"))
        self.assertTrue(await db.update_decision_status(n, "executed", "ok", "pending_approval"))
        await db.set_decided_by(n, "somchai")
        self.assertTrue(await db.update_decision_status(n, "reverted", "undone", "executed"))
        refused = await self.make("deny", "rejected")
        self.assertEqual(await self.ops(), ["baseline", "insert"] + ["update"] * 4)
        await self.sql(f"DELETE FROM decisions WHERE id = {refused}")
        self.assertEqual((await self.ops())[-1], "delete")
        self.assertEqual(await self.problems(), "")

    async def test_rolled_back_change_leaves_no_entry(self):
        async with await db._connect() as conn:
            await conn.execute("UPDATE decisions SET result = 'x'")
            await conn.rollback()
        self.assertEqual((await self.ops(), await self.problems()), (["baseline"], ""))

    async def test_many_writers_at_once_make_one_chain(self):
        ids = await asyncio.gather(*(self.make() for _ in range(25)))
        await asyncio.gather(*(db.update_decision_status(n, "rejected", "x", "pending_approval") for n in ids))
        self.assertEqual((await self.problems(), len(await self.ops())), ("", 51))

    async def test_log_is_append_only(self):
        for text in ("UPDATE decision_log SET entry = ''", "DELETE FROM decision_log", "TRUNCATE decision_log"):
            with self.assertRaisesRegex(Exception, "append-only"):
                await self.sql(text)

    async def test_edited_and_removed_entries(self):
        n = await self.make()
        await db.update_decision_status(n, "rejected")
        await self.sql(OFF + "UPDATE decision_log SET entry = replace(entry, '203.0.113.9', '203.0.113.8') WHERE seq = 2")
        self.assertIn("entry 2 was changed", await self.problems())
        await self.sql(OFF + "DELETE FROM decision_log WHERE seq = 2")
        self.assertIn("entries 2 to 2 are missing", await self.problems())

    async def test_edited_entry_with_a_fresh_hash_breaks_the_next_link(self):
        n = await self.make()
        await db.update_decision_status(n, "rejected")
        await self.sql(OFF + "UPDATE decision_log SET entry = replace(entry, '203.0.113.9', '203.0.113.8') WHERE seq = 2;"
                       "UPDATE decision_log SET hash = encode(sha256(convert_to(prev_hash || entry,'UTF8')),'hex') WHERE seq = 2")
        self.assertEqual(await self.problems(), "entry 3 does not continue entry 2")

    async def test_decision_changed_behind_the_log(self):
        n = await self.make()
        await self.sql(OFF + f"UPDATE decisions SET decided_by = 'somying', policy_checks = '[]' WHERE id = {n}")
        self.assertEqual(await self.problems(),
                         f"decision {n} was changed outside the log: decided_by, policy_checks_sha256")
        await self.sql(OFF + f"DELETE FROM decisions WHERE id = {n}")
        self.assertEqual(await self.problems(), f"decision {n} was deleted outside the log")
        await self.sql(OFF + "INSERT INTO decisions(id,action,policy_verdict,status) VALUES (9001,'x','approve','executed')")
        self.assertIn("decision 9001 is not in the log", await self.problems())

    async def test_cut_or_rebuilt_log_is_found_with_an_earlier_hash(self):
        n = await self.make()
        await db.set_decided_by(n, "somchai")
        noted = await decision_log.verify()
        known = {noted["entries"]: noted["head"]}
        await db.update_decision_status(n, "rejected")
        self.assertEqual(await self.problems(known), "")
        await self.sql("DROP TABLE decision_log")
        await decision_log.init_schema()  # rebuilt from the present decisions: consistent in itself
        self.assertEqual(await self.problems(), "")
        self.assertIn("is gone", await self.problems(known))
        await self.make()
        self.assertIn("the log was rebuilt", await self.problems(known))

    async def test_new_column_is_no_change(self):
        await self.sql("ALTER TABLE decisions ADD COLUMN later_column int DEFAULT 1")
        try:
            self.assertEqual(await self.problems(), "")
        finally:
            await self.sql("ALTER TABLE decisions DROP COLUMN later_column")


if __name__ == "__main__":
    unittest.main()
