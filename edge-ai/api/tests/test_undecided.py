"""The decision loop looks at recent analyses, and at the whole history now and then."""

import asyncio
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.agents import decider
from app.integrations import dashboard_db, db


class Loop(unittest.IsolatedAsyncioTestCase):
    async def test_first_tick_and_every_hour_look_at_everything(self):
        ticks = AsyncMock(side_effect=[0, 0, RuntimeError("db"), 0, asyncio.CancelledError()])
        clock = iter([10.0, 40.0, 10.0 + decider.FULL_EVERY, 4000.0, 4030.0])
        with (
            patch.object(decider, "decide_pending_once", ticks),
            patch.object(decider.time, "monotonic", lambda: next(clock)),
            patch.object(decider.asyncio, "sleep", AsyncMock()),
            self.assertRaises(asyncio.CancelledError),
        ):
            await decider.run()
        # the third (hourly) look failed, so the fourth tick tries the whole history again
        self.assertEqual([c.args for c in ticks.call_args_list],
                         [(), (decider.RECENT_HOURS,), (), (), (decider.RECENT_HOURS,)])


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test DB not configured")
class Query(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        p = patch.object(db.settings, "database_url", dsn)
        p.start()
        self.addCleanup(p.stop)
        await db.init_schema()
        await db.init_schema()  # the indexes may exist already
        await dashboard_db.init_schema()
        async with await db._connect() as conn:
            await conn.execute("TRUNCATE incidents, decisions CASCADE")
            await conn.execute("""INSERT INTO incidents(alert_id,source,kind,event,analysis,analyzed_at) VALUES
                ('old','s','k','{}','{"n":1}',now()-interval '3 days'),
                ('decided','s','k','{}','{"n":2}',now()),
                ('new','s','k','{"event":{"source":{"cn":"TH"}}}','{"n":3}',now()),
                ('waiting','s','k','{}',NULL,NULL)""")
            await conn.execute("""INSERT INTO decisions(incident_alert_id,action,policy_verdict,status)
                VALUES ('decided','none','deny','rejected'),('x','none','deny','pending_approval')""")
            await conn.commit()

    async def test_undecided(self):
        every = await db.list_analyzed_without_decision()
        self.assertEqual([r["alert_id"] for r in every], ["new", "old"])
        self.assertEqual((every[0]["analysis"], every[0]["country"]), ({"n": 3}, "TH"))
        self.assertEqual([r["alert_id"] for r in await db.list_analyzed_without_decision(24)], ["new"])

    async def test_limit_keeps_the_newest_undecided(self):
        async with await db._connect() as conn:
            await conn.execute("""INSERT INTO incidents(alert_id,source,kind,event,analysis,analyzed_at)
                SELECT 'n'||g,'s','k','{}','{}',now() FROM generate_series(1,60) g""")
            await conn.commit()
        found = [r["alert_id"] for r in await db.list_analyzed_without_decision(24)]
        self.assertEqual(found, [f"n{g}" for g in range(60, 10, -1)])

    async def test_summary_counts(self):
        s = await dashboard_db.summary()
        self.assertEqual((s["incidents"], s["analyzed"], s["pending"], s["executed"]), (4, 3, 1, 0))


if __name__ == "__main__":
    unittest.main()
