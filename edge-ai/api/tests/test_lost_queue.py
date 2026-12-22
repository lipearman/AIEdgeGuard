"""LLM quota pauses follow Retry-After; incidents lost from the queue are recovered."""

import asyncio
import json
import os
import sys
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
from app import worker
from app.integrations import db, openai_client

NOW = datetime.now(UTC)


def status_error(code, headers=None):
    request = httpx.Request("POST", "https://llm.example/v1/chat/completions")
    response = httpx.Response(code, headers=headers or {}, request=request)
    return httpx.HTTPStatusError("x", request=request, response=response)


class RetryAfter(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.addCleanup(setattr, openai_client, "_cooldown_until", 0.0)

    async def paused_for(self, exc):
        with patch.object(openai_client.aioredis, "from_url", side_effect=openai_client.aioredis.RedisError):
            await openai_client._failed(exc)
        return openai_client._cooldown_until - time.monotonic()

    async def test_quota_429_waits_as_long_as_the_provider_says(self):
        self.assertAlmostEqual(await self.paused_for(status_error(429, {"retry-after": "29796"})), 29796, delta=2)

    async def test_pause_is_capped_and_never_shorter_than_a_minute(self):
        self.assertAlmostEqual(await self.paused_for(status_error(429, {"retry-after": "999999"})), 86400, delta=2)
        self.assertAlmostEqual(await self.paused_for(status_error(429, {"retry-after": "1"})), 60, delta=2)
        self.assertAlmostEqual(await self.paused_for(status_error(429, {"retry-after": "soon"})), 60, delta=2)

    async def test_other_failures_keep_the_one_minute_pause(self):
        self.assertAlmostEqual(await self.paused_for(status_error(503, {"retry-after": "5000"})), 60, delta=2)
        self.assertAlmostEqual(await self.paused_for(httpx.ConnectError("down")), 60, delta=2)

    def test_paused_client_raises_a_connect_error_subclass(self):
        openai_client._cooldown_until = time.monotonic() + 100
        with self.assertRaises(openai_client.LLMCoolingDown) as caught:
            openai_client._check_cooldown()
        self.assertIsInstance(caught.exception, httpx.ConnectError)


class DrainPause(unittest.IsolatedAsyncioTestCase):
    async def test_drain_stops_at_the_first_paused_event_and_leaves_the_rest_pending(self):
        r = AsyncMock()
        r.xautoclaim.return_value = ["0-0", [(f"{i}-0", {"json": "{}"}) for i in range(5)]]
        process = AsyncMock(side_effect=openai_client.LLMCoolingDown("wait"))
        with patch.object(worker, "_process", process):
            claimed = await worker._drain_pending(r)
        self.assertEqual(process.await_count, 1)
        self.assertEqual(claimed, 0)


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test DB not configured")
class LostQueue(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        p = patch.object(db.settings, "database_url", dsn)
        p.start()
        self.addCleanup(p.stop)
        await db.init_schema()
        rows = [  # alert_id, created hours ago, queued hours ago (None = never), analyzed
            ("recent-lost", 48, 47, False),
            ("old-lost", 24 * 20, 24 * 20, False),
            ("waiting-today", 5, 5, False),
            ("never-queued", 3, None, False),
            ("done", 48, 47, True),
        ]
        async with await db._connect() as conn:
            await conn.execute("TRUNCATE incidents CASCADE")
            for alert_id, created, queued, analyzed in rows:
                await conn.execute(
                    """INSERT INTO incidents(alert_id,source,kind,severity,event,created_at,queued_at,analysis)
                       VALUES (%s,'wazuh','alert','high','{}',%s,%s,%s)""",
                    (alert_id, NOW - timedelta(hours=created),
                     NOW - timedelta(hours=queued) if queued is not None else None,
                     json.dumps({"attack_type": "kept"}) if analyzed else None))
            await conn.commit()

    async def state(self):
        async with await db._connect() as conn:
            cur = await conn.execute("SELECT alert_id, queued_at IS NULL, analysis FROM incidents")
            return {a: (q, an) for a, q, an in await cur.fetchall()}

    async def test_recent_lost_requeued_old_lost_skipped_others_untouched(self):
        before = await self.state()
        self.assertEqual(await db.recover_lost_queue(), (1, 1))
        after = await self.state()
        self.assertEqual(after["recent-lost"], (True, None))
        old = after["old-lost"][1]
        self.assertEqual(old["execution_provenance"]["execution"], "lost_from_queue")
        self.assertEqual(old["recommended_action"]["action_type"], "none")
        self.assertEqual(old["severity"], "high")
        for untouched in ("waiting-today", "never-queued", "done"):
            self.assertEqual(after[untouched], before[untouched])
        published = await db.list_unqueued()
        self.assertEqual({p["event_id"] for p in published}, {"recent-lost", "never-queued"})
        self.assertEqual(await db.recover_lost_queue(), (0, 0))

class AutoCopy(unittest.IsolatedAsyncioTestCase):
    async def test_runs_at_most_every_five_minutes_and_survives_errors(self):
        from app import reanalyze_cli, watcher

        copy = AsyncMock(side_effect=[RuntimeError("db down"), 3])
        with patch.object(watcher, "_last_copy", 0.0), patch.object(reanalyze_cli, "auto_copy", copy):
            self.assertTrue(await watcher.auto_copy_due(1000.0))   # error swallowed
            self.assertFalse(await watcher.auto_copy_due(1000.0 + watcher.AUTO_COPY_EVERY - 1))
            self.assertTrue(await watcher.auto_copy_due(1000.0 + watcher.AUTO_COPY_EVERY))
        self.assertEqual(copy.await_count, 2)


if __name__ == "__main__":
    unittest.main()
