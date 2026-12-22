"""Host isolation (allowlist, two-person rule), approvals identity, throttle removal."""

import asyncio
import json
import os
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
from app import containment, identity, main
from app.agents import decision, defense
from app.integrations import db, throttle_store, wazuh_client

PW = "correct horse battery"
H = {identity.CSRF_HEADER: "1"}


def policy_with(allowed=(), protected=("000", "003")):
    real = decision.load_policy()
    pol = json.loads(json.dumps(real))
    pol["host_isolation"]["allowed_agents"] = list(allowed)
    pol["host_isolation"]["protected_agents"] = list(protected)
    return patch.object(decision, "load_policy", return_value=pol)


def client():
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")


class IsolationPolicy(unittest.IsolatedAsyncioTestCase):
    def test_shipped_policy_allows_nothing_and_ai_cannot_propose_it(self):
        pol = decision.load_policy()
        self.assertEqual(pol["host_isolation"]["allowed_agents"], [])
        self.assertNotIn("isolate_host", pol["allowlist"]["actions"])
        verdict = decision.evaluate(
            proposal={"action_type": "isolate_host", "target": "wazuh-agent:001"},
            attack_type="Brute Force Attempt",
            confidence=0.99,
            severity="high",
            source_ip="203.0.113.7",
        )
        self.assertEqual(verdict.verdict, "deny")
        with self.assertRaisesRegex(ValueError, "not in policy"):
            defense.isolation_target("wazuh-agent:001")

    def test_target_rules(self):
        with policy_with(allowed=["005", "003", "000"]):
            self.assertEqual(defense.isolation_target("wazuh-agent:005"), "005")
            for bad, why in (
                ("wazuh-agent:003", "protected"),
                ("wazuh-agent:000", "protected"),
                ("wazuh-agent:5", "3-5 digits"),
                ("203.0.113.7", "wazuh-agent"),
            ):
                with self.assertRaisesRegex(ValueError, why):
                    defense.isolation_target(bad)
            self.assertEqual(defense.isolation_policy()["required_approvals"], 2)

    def test_required_approvals_never_below_two(self):
        pol = json.loads(json.dumps(decision.load_policy()))
        pol["host_isolation"]["required_approvals"] = 1
        with patch.object(decision, "load_policy", return_value=pol):
            self.assertEqual(defense.isolation_policy()["required_approvals"], 2)

    async def test_executor_fails_closed(self):
        with policy_with(allowed=["005"]):
            with patch.object(wazuh_client.settings, "wazuh_api_url", ""):
                r = await defense.execute("isolate_host", "wazuh-agent:005", 600, "t")
            self.assertFalse(r["ok"])
            self.assertIn("not configured", r["detail"])
            r = await defense.execute("isolate_host", "wazuh-agent:006", 600, "t")
            self.assertFalse(r["ok"])
            with patch.object(wazuh_client, "run_isolation", AsyncMock(return_value={"agent": "005"})) as run:
                r = await defense.execute("isolate_host", "wazuh-agent:005", 99999, "t")
            self.assertTrue(r["ok"])
            run.assert_awaited_with("005", "isolate", 3600, reason="t")  # clamped to max_seconds
        # release needs no allowlist (restoring is the safe direction)
        with patch.object(wazuh_client, "run_isolation", AsyncMock(return_value={})) as run:
            r = await defense.execute("release_host", "wazuh-agent:001", 0, "t")
        self.assertTrue(r["ok"])
        self.assertEqual(run.await_args.args[:2], ("001", "release"))


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test DB not configured")
class TwoPerson(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        for p in (
            patch.object(db.settings, "database_url", dsn),
            patch.object(main.settings, "operation_key", "break-glass-key"),
        ):
            p.start()
            self.addCleanup(p.stop)
        await db.init_schema()
        await identity.init_schema()
        async with await db._connect() as conn:
            await conn.execute("TRUNCATE edgeguard_sessions, edgeguard_auth_audit, edgeguard_users, decisions CASCADE")
            await conn.commit()
        self.clients = []

    async def asyncTearDown(self):
        for c in self.clients:
            await c.aclose()

    async def user(self, name, role):
        u = await identity.create_user(name, PW, role)
        c = client()
        self.clients.append(c)
        code = identity.totp_code(u["totp_secret"], int(time.time() // 30))
        r = await c.post("/api/v1/auth/login", json={"username": name, "password": PW, "code": code})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    async def test_isolation_needs_allowlist_and_two_different_people(self):
        alice = await self.user("alice", "responder")
        bob = await self.user("bob", "responder")
        analyst = await self.user("ann", "analyst")
        body = {"agent_id": "005", "reason": "contain a compromised lab host"}

        # empty allowlist (shipped policy): refused before anything is stored
        r = await alice.post("/api/v1/containment/isolate", json=body, headers=H)
        self.assertEqual(r.status_code, 403)
        self.assertIn("allowed_agents", r.text)

        with policy_with(allowed=["005"]), patch.object(
            wazuh_client, "run_isolation", AsyncMock(return_value={"agent": "005"})
        ) as run:
            self.assertEqual((await analyst.post("/api/v1/containment/isolate", json=body, headers=H)).status_code, 403)
            async with client() as glass:
                r = await glass.post("/api/v1/containment/isolate", json=body, headers={"X-Operation-Key": "break-glass-key"})
            self.assertEqual(r.status_code, 403)  # break-glass is not a person

            r = await alice.post("/api/v1/containment/isolate", json=body, headers=H)
            self.assertEqual(r.status_code, 200, r.text)
            did = r.json()["decision_id"]
            self.assertEqual(r.json()["status"], "awaiting_second_approval")

            # the requester cannot be the second person; nor can the key
            self.assertEqual((await alice.post(f"/api/v1/decisions/{did}/approve", headers=H)).status_code, 409)
            async with client() as glass:
                r = await glass.post(f"/api/v1/decisions/{did}/approve", headers={"X-Operation-Key": "break-glass-key"})
            self.assertEqual(r.status_code, 403)
            run.assert_not_awaited()

            r = await bob.post(f"/api/v1/decisions/{did}/approve", headers=H)
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["status"], "executed")
            run.assert_awaited_once()
            self.assertEqual(run.await_args.args[:2], ("005", "isolate"))
            d = await db.get_decision(did)
            self.assertEqual(d["decided_by"], "user_session_totp:alice + user_session_totp:bob")
            self.assertEqual([a["username"] for a in d["approvals"]], ["alice", "bob"])
            # executed: a third approval changes nothing
            self.assertEqual((await bob.post(f"/api/v1/decisions/{did}/approve", headers=H)).status_code, 409)
            run.assert_awaited_once()

    async def test_reject_is_a_single_veto_and_records_who(self):
        alice = await self.user("alice", "responder")
        with policy_with(allowed=["005"]):
            r = await alice.post("/api/v1/containment/isolate", json={"agent_id": "005", "reason": "lab host test"}, headers=H)
            did = r.json()["decision_id"]
            r = await alice.post(f"/api/v1/decisions/{did}/reject", headers=H)
        self.assertEqual(r.json(), {"decision_id": did, "status": "rejected", "decided_by": "user_session_totp:alice"})

    async def test_single_approval_records_the_approver(self):
        alice = await self.user("alice", "responder")
        did = await db.create_decision("x", "temporary_ip_block", "203.0.113.7", 600, 0.9, "high", "pending_approval", "r", [], "pending_approval")
        with patch.object(defense, "execute", AsyncMock(return_value={"ok": True})):
            r = await alice.post(f"/api/v1/decisions/{did}/approve", headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((await db.get_decision(did))["decided_by"], "user_session_totp:alice")

    async def test_throttle_removal_is_recorded(self):
        alice = await self.user("alice", "responder")
        with patch.object(throttle_store, "remove_throttle", AsyncMock(return_value=1)) as rm:
            r = await alice.post("/api/v1/throttles/203.0.113.9/remove", json={"reason": "false positive"}, headers=H)
            bad = await alice.post("/api/v1/throttles/not-an-ip/remove", headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(bad.status_code, 422)
        rm.assert_awaited_once_with("203.0.113.9")
        d = await db.get_decision(r.json()["decision_id"])
        self.assertEqual((d["action"], d["status"], d["decided_by"]), ("remove_rate_limit", "executed", "user_session_totp:alice"))

    async def test_revert_lifts_an_executed_block_once(self):
        alice = await self.user("alice", "responder")
        did = await db.create_decision("x", "temporary_ip_block", "203.0.113.7", 900, 0.9, "high", "approve", "r", [], "auto_execute")
        await db.update_decision_status(did, "executed")  # sets executed_at
        pending = await db.create_decision("y", "rate_limit", "203.0.113.8", 900, 0.9, "high", "approve", "r", [], "pending_approval")
        with patch.object(defense, "execute", AsyncMock(return_value={"ok": True})) as run:
            r = await alice.post(f"/api/v1/decisions/{did}/revert", json={"reason": "false positive"}, headers=H)
            again = await alice.post(f"/api/v1/decisions/{did}/revert", headers=H)
            waiting = await alice.post(f"/api/v1/decisions/{pending}/revert", headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((again.status_code, waiting.status_code), (409, 409))
        self.assertEqual(run.await_args.args[:2], ("remove_ip_block", "203.0.113.7"))
        self.assertEqual((await db.get_decision(did))["status"], "reverted")
        undo = await db.get_decision(r.json()["undo_decision_id"])
        self.assertEqual((undo["action"], undo["decided_by"]), ("remove_ip_block", "user_session_totp:alice"))
        # still counts for the cooldown: no automatic repeat right after an undo
        self.assertEqual(await db.count_recent_blocks("203.0.113.7", 1800), 1)

    async def test_failed_revert_keeps_the_action_in_force(self):
        alice = await self.user("alice", "responder")
        did = await db.create_decision("x", "rate_limit", "203.0.113.7", 900, 0.9, "high", "approve", "r", [], "executed")
        with patch.object(defense, "execute", AsyncMock(return_value={"ok": False, "detail": "redis down"})):
            r = await alice.post(f"/api/v1/decisions/{did}/revert", headers=H)
        self.assertEqual(r.status_code, 502)
        self.assertEqual((await db.get_decision(did))["status"], "executed")


if __name__ == "__main__":
    unittest.main()
