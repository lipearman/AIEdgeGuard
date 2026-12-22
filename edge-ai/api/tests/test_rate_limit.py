"""Rate limiting: policy gate, executor verbs, decider cooldown and the gateway
throttle service (edge-guard/throttle/throttle.py). No live Redis or gateway.

Run: python -m unittest discover -s edge-ai/api/tests -p 'test_rate_limit.py' -v
"""

import asyncio
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

from app.agents import decider, decision, defense
from app.integrations import db, throttle_store

_THROTTLE_PATH = Path(__file__).resolve().parents[3] / "edge-guard" / "throttle" / "throttle.py"
_spec = importlib.util.spec_from_file_location("aiedge_throttle", _THROTTLE_PATH)
throttle = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(throttle)


class RateLimitPolicyTests(unittest.TestCase):
    def evaluate(self, **changes):
        args = {
            "proposal": {"action_type": "rate_limit", "target": "source_ip", "duration_seconds": 600},
            "attack_type": "Brute Force Attempt",
            "confidence": 0.85,
            "severity": "medium",
            "source_ip": "203.0.113.7",
        }
        args.update(changes)
        return decision.evaluate(**args)

    def test_rate_limit_is_an_allowed_verb(self):
        self.assertIn("rate_limit", decision.load_policy()["allowlist"]["actions"])
        d = self.evaluate()
        self.assertEqual((d.verdict, d.action, d.target, d.duration_seconds),
                         ("approve", "rate_limit", "203.0.113.7", 600))

    def test_policy_owns_throttle_parameters(self):
        spec = decision.load_policy()["rate_limit"]
        self.assertEqual(defense.rate_limit_params(),
                         (float(spec["requests_per_second"]), int(spec["burst"])))

    def test_same_gates_as_blocks(self):
        self.assertEqual(self.evaluate(source_ip="100.96.132.10").verdict, "pending_approval")
        self.assertEqual(self.evaluate(source_ip="172.18.0.5").verdict, "pending_approval")
        self.assertEqual(self.evaluate(confidence=0.3).verdict, "pending_approval")
        self.assertEqual(self.evaluate(needs_human_review=True).verdict, "pending_approval")
        self.assertEqual(
            self.evaluate(proposal={"action_type": "rate_limit", "target": "198.51.100.1"}).verdict,
            "deny",
        )
        self.assertEqual(
            self.evaluate(proposal={"action_type": "rate_limit", "duration_seconds": 99999}).duration_seconds,
            900,  # max_duration_seconds 3600, then the automatic cap
        )
        held = self.evaluate(confidence=0.3, proposal={"action_type": "rate_limit", "duration_seconds": 99999})
        self.assertEqual(held.duration_seconds, 3600)  # a human may still approve up to the max

    def test_cooldown_message_names_the_action(self):
        d = self.evaluate(recent_same_target=1)
        self.assertEqual(d.verdict, "pending_approval")
        self.assertIn("rate-limited", d.reason)
        self.assertIn("rate_limit", d.reason)

    def test_unknown_verbs_still_denied(self):
        for verb in ["review_web_rule", "escalate", "remove_rate_limit", "isolate_host"]:
            with self.subTest(verb=verb):
                self.assertEqual(self.evaluate(proposal={"action_type": verb}).verdict, "deny")


class RateLimitExecutorTests(unittest.IsolatedAsyncioTestCase):
    async def test_rate_limit_sets_throttle_with_ttl(self):
        with patch.object(throttle_store, "set_throttle", AsyncMock()) as setter:
            result = await defense.execute("rate_limit", "203.0.113.7", 600, justification="test")
        self.assertTrue(result["ok"])
        rps, burst = defense.rate_limit_params()
        setter.assert_awaited_once()
        args, kwargs = setter.await_args
        self.assertEqual(args, ("203.0.113.7", 600, rps, burst))
        self.assertIn("test", kwargs["reason"])

    async def test_duration_is_clamped_and_never_permanent(self):
        for given, expected in [(0, 900), (-5, 1), (10**9, 86400)]:
            with self.subTest(given=given), patch.object(throttle_store, "set_throttle", AsyncMock()) as setter:
                await defense.execute("rate_limit", "203.0.113.7", given, justification="t")
                self.assertEqual(setter.await_args.args[1], expected)

    async def test_bad_target_is_refused(self):
        with patch.object(throttle_store, "set_throttle", AsyncMock()) as setter:
            for target in ["", "source_ip", "203.0.113.7; rm -rf /", "*"]:
                with self.subTest(target=target):
                    result = await defense.execute("rate_limit", target, 600, justification="t")
                    self.assertFalse(result["ok"])
            setter.assert_not_awaited()

    async def test_target_is_canonicalised(self):
        with patch.object(throttle_store, "set_throttle", AsyncMock()) as setter:
            await defense.execute("rate_limit", " 2001:DB8::1 ", 60, justification="t")
        self.assertEqual(setter.await_args.args[0], "2001:db8::1")

    async def test_remove_rate_limit(self):
        with patch.object(throttle_store, "remove_throttle", AsyncMock(return_value=1)) as remover:
            result = await defense.execute("remove_rate_limit", "203.0.113.7", 0, justification="t")
        self.assertTrue(result["ok"])
        remover.assert_awaited_once_with("203.0.113.7")

    async def test_bad_policy_values_fall_back_to_safe_defaults(self):
        for spec in [{"requests_per_second": "x"}, {"requests_per_second": 0}, {"requests_per_second": float("nan")}]:
            with self.subTest(spec=spec), patch.object(decision, "load_policy", return_value={"rate_limit": spec}):
                rps, burst = defense.rate_limit_params()
                self.assertGreater(rps, 0)
                self.assertGreaterEqual(burst, 1)


class RateLimitDeciderTests(unittest.IsolatedAsyncioTestCase):
    async def test_cooldown_counts_every_enforcement(self):
        incident = {
            "alert_id": "x",
            "source_ip": "203.0.113.7",
            "severity": "medium",
            "analysis": {
                "confidence": 0.9,
                "attack_type": "Brute Force Attempt",
                "needs_human_review": False,
                "recommended_action": {"action_type": "rate_limit", "duration_seconds": 600},
            },
        }
        with (
            patch.object(db, "list_analyzed_without_decision", return_value=[incident]),
            patch.object(db, "count_recent_blocks", return_value=0) as count,
            patch.object(db, "count_known_user_hits", return_value=0),
            patch.object(db, "create_decision", return_value=1) as create,
            patch.object(defense, "execute_stored") as execute,
            patch.object(decider.settings, "defense_auto_execute", False),
        ):
            await decider.decide_pending_once()
        # a block may be softened to a rate limit: both count for the cooldown
        self.assertEqual(
            sorted(c.kwargs["action"] for c in count.await_args_list),
            ["rate_limit", "temporary_ip_block"],
        )
        self.assertEqual(create.await_args.kwargs["action"], "rate_limit")
        self.assertEqual(create.await_args.kwargs["status"], "pending_approval")  # dry-run
        execute.assert_not_awaited()

    async def test_non_enforcing_proposal_is_rejected(self):
        incident = {
            "alert_id": "y",
            "source_ip": "203.0.113.7",
            "severity": "medium",
            "analysis": {"confidence": 0.9, "attack_type": "Brute Force Attempt",
                         "recommended_action": {"action_type": "escalate"}},
        }
        with (
            patch.object(db, "list_analyzed_without_decision", return_value=[incident]),
            patch.object(db, "count_recent_blocks", return_value=0),
            patch.object(db, "count_known_user_hits", return_value=0),
            patch.object(db, "create_decision", return_value=1) as create,
        ):
            await decider.decide_pending_once()
        self.assertEqual(create.await_args.kwargs["status"], "rejected")


TRUSTED = throttle.parse_trusted("127.0.0.1/32,::1/128,172.30.42.1/32")


class ThrottleClientIpTests(unittest.TestCase):
    def test_rightmost_untrusted_entry_wins(self):
        cases = {
            "203.0.113.9, 172.30.42.1, 127.0.0.1": "203.0.113.9",   # Funnel path
            "203.0.113.9, 127.0.0.1": "203.0.113.9",                # local entrypoint
            "6.6.6.6, 203.0.113.9, 172.30.42.1, 127.0.0.1": "203.0.113.9",  # spoofed left entry
            "172.30.42.1, 127.0.0.1": "",                            # only our proxies
            "": "",
            "garbage, 127.0.0.1": "",
            "::ffff:203.0.113.9, 127.0.0.1": "203.0.113.9",          # mapped IPv6
        }
        for xff, expected in cases.items():
            with self.subTest(xff=xff):
                self.assertEqual(throttle.client_ip(xff, TRUSTED), expected)


class FakeRedis:
    def __init__(self, data):
        self.data = data  # key -> (value or None, pttl)

    def cmd(self, *args):
        name = args[0]
        if name == "SCAN":
            return [b"0", [k.encode() for k in self.data]]
        key = args[1].decode() if isinstance(args[1], bytes) else args[1]
        value, ttl = self.data.get(key, (None, -2))
        if name == "GET":
            return None if value is None else value.encode()
        if name == "PTTL":
            return ttl
        raise AssertionError(name)


class ThrottleStateTests(unittest.TestCase):
    def test_only_valid_keys_with_ttl_are_loaded(self):
        good = json.dumps({"rps": 2, "burst": 5})
        redis = FakeRedis({
            "edgeguard:throttle:203.0.113.9": (good, 60000),
            "edgeguard:throttle:203.0.113.10": (good, -1),            # no TTL: ignored
            "edgeguard:throttle:not-an-ip": (good, 60000),
            "edgeguard:throttle:203.0.113.11": ("{bad json", 60000),
            "edgeguard:throttle:203.0.113.12": (json.dumps({"rps": 0, "burst": 5}), 60000),
            "edgeguard:throttle:203.0.113.13": (json.dumps({"rps": 1e9, "burst": 10**9}), 60000),
        })
        found = throttle.read_throttles(redis, now=100.0)
        self.assertEqual(set(found), {"203.0.113.9", "203.0.113.13"})
        self.assertEqual(found["203.0.113.9"], (2.0, 5, 160.0))
        self.assertEqual(found["203.0.113.13"][:2], (throttle.MAX_RPS, throttle.MAX_BURST))

    def test_token_bucket_and_expiry(self):
        state = throttle.Throttles()
        state.replace({"203.0.113.9": (1.0, 3, 50.0)}, now=0.0)
        results = [state.check("203.0.113.9", 0.0)[0] for _ in range(5)]
        self.assertEqual(results, [True, True, True, False, False])
        allowed, retry = state.check("203.0.113.9", 0.0)
        self.assertEqual((allowed, retry), (False, 1))
        self.assertTrue(state.check("203.0.113.9", 1.0)[0])          # refilled one token
        self.assertTrue(state.check("198.51.100.1", 0.0)[0])         # other clients untouched
        self.assertTrue(state.check("", 0.0)[0])                     # unknown client: open
        self.assertTrue(state.check("203.0.113.9", 50.0)[0])         # deadline passed
        self.assertEqual(state.snapshot(50.0), [])

    def test_refresh_keeps_bucket_and_drops_removed_keys(self):
        state = throttle.Throttles()
        state.replace({"203.0.113.9": (1.0, 2, 100.0)}, now=0.0)
        state.check("203.0.113.9", 0.0)
        state.check("203.0.113.9", 0.0)
        state.replace({"203.0.113.9": (1.0, 2, 200.0)}, now=0.0)    # same spec: tokens kept
        self.assertFalse(state.check("203.0.113.9", 0.0)[0])
        state.replace({}, now=0.0)                                   # key deleted = rollback
        self.assertTrue(state.check("203.0.113.9", 0.0)[0])


class MiniRedisParserTests(unittest.TestCase):
    def parse(self, raw: bytes):
        client = throttle.MiniRedis("unused", 0, 0)
        client.reader = io.BytesIO(raw)
        return client._read()

    def test_resp_replies(self):
        self.assertEqual(self.parse(b"+OK\r\n"), b"OK")
        self.assertEqual(self.parse(b":42\r\n"), 42)
        self.assertEqual(self.parse(b"$-1\r\n"), None)
        self.assertEqual(self.parse(b"$5\r\nhello\r\n"), b"hello")
        self.assertEqual(self.parse(b"*2\r\n$1\r\n0\r\n*1\r\n$3\r\nkey\r\n"), [b"0", [b"key"]])
        with self.assertRaises(throttle.RedisError):
            self.parse(b"-ERR nope\r\n")
        with self.assertRaises(throttle.RedisError):
            self.parse(b"$5\r\nhel")


if __name__ == "__main__":
    unittest.main()
