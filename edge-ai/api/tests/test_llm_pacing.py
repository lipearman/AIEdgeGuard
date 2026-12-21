"""External LLM calls start at least llm_min_interval_seconds apart."""

import asyncio
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
from app.integrations import openai_client


class Pacing(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        openai_client._next_slot = 0.0
        openai_client._pace_lock = asyncio.Lock()
        self.addCleanup(setattr, openai_client, "_next_slot", 0.0)

    async def starts(self, gap, calls):
        times = []

        async def one():
            await openai_client._pace()
            times.append(time.monotonic())

        with patch.object(openai_client.settings, "llm_min_interval_seconds", gap):
            await asyncio.gather(*(one() for _ in range(calls)))
        return sorted(times)

    async def test_calls_are_spaced_even_when_they_arrive_together(self):
        times = await self.starts(0.2, 3)
        gaps = [b - a for a, b in zip(times, times[1:])]
        self.assertTrue(all(g >= 0.18 for g in gaps), gaps)

    async def test_first_call_does_not_wait(self):
        started = time.monotonic()
        await self.starts(5, 1)
        self.assertLess(time.monotonic() - started, 0.5)

    async def test_zero_turns_pacing_off(self):
        started = time.monotonic()
        await self.starts(0, 5)
        self.assertLess(time.monotonic() - started, 0.5)

    async def test_a_failure_during_the_wait_stops_the_call_before_it_is_counted(self):
        openai_client._next_slot = time.monotonic() + 0.2
        spend = patch.object(openai_client, "_spend")

        async def fail_meanwhile():
            await asyncio.sleep(0.05)
            openai_client._cooldown_until = time.monotonic() + 60

        self.addCleanup(setattr, openai_client, "_cooldown_until", 0.0)
        with (
            patch.object(openai_client.settings, "llm_min_interval_seconds", 1),
            patch.object(openai_client, "_base", return_value="https://llm.example/v1"),
            spend as spent,
        ):
            task = asyncio.create_task(openai_client.chat_json("s", "u", 5, operator=False))
            await fail_meanwhile()
            with self.assertRaises(openai_client.LLMCoolingDown):
                await task
        spent.assert_not_called()


if __name__ == "__main__":
    unittest.main()
