"""Independent evidence sign-off: two different named people, two sensor families."""

import asyncio
import json
import os
import sys
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
from app import case_checks, cases, identity, main, signoffs
from app.integrations import db

PW = "correct horse battery"
H = {identity.CSRF_HEADER: "1"}


def graph(*sources):
    return {"nodes": [{"id": f"n{i}", "source": s} for i, s in enumerate(sources)]}


def report(states, state="consistent_with_retained_evidence"):
    return {"state": state, "nodes": [{"node": f"n{i}", "state": s} for i, s in enumerate(states)]}


class Families(unittest.TestCase):
    def test_gateway_and_crowdsec_are_one_family(self):
        g = graph("http_gateway", "crowdsec", "stored_policy_record")
        self.assertEqual(signoffs.families(g, report(["consistent"] * 3)), ["gateway"])
        g = graph("http_gateway", "wazuh", "suricata")
        self.assertEqual(signoffs.families(g, report(["consistent"] * 3)), ["gateway", "host", "network_ids"])
        # an inconsistent node does not count
        self.assertEqual(signoffs.families(g, report(["consistent", "changed_since_snapshot", "consistent"])),
                         ["gateway", "network_ids"])

    def test_outcomes(self):
        two = ["gateway", "host"]
        ok = "consistent_with_retained_evidence"
        self.assertEqual(signoffs.outcome({"families": two, "check_state": ok}), "awaiting_checker")
        self.assertEqual(signoffs.outcome({"verdict": "disputed", "families": two, "check_state": ok}), "disputed")
        self.assertEqual(signoffs.outcome({"verdict": "confirmed", "families": two, "check_state": ok}), "independently_verified")
        self.assertEqual(signoffs.outcome({"verdict": "confirmed", "families": ["gateway"], "check_state": ok}), "confirmed_limited")
        self.assertEqual(signoffs.outcome({"verdict": "confirmed", "families": two, "check_state": "inconsistent"}), "confirmed_limited")


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test DB not configured")
class MakerChecker(unittest.IsolatedAsyncioTestCase):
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
        await cases.init_schema()
        await case_checks.init_schema()
        await signoffs.init_schema()
        async with await db._connect() as conn:
            await conn.execute(
                "TRUNCATE evidence_signoff_checks, evidence_signoffs, case_operator_reviews, case_checks, evidence_cases, "
                "edgeguard_sessions, edgeguard_auth_audit, edgeguard_users CASCADE"
            )
            await conn.commit()
        self.clients = []

    async def asyncTearDown(self):
        for c in self.clients:
            await c.aclose()

    async def user(self, name, role="analyst"):
        u = await identity.create_user(name, PW, role)
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")
        self.clients.append(c)
        code = identity.totp_code(u["totp_secret"], int(time.time() // 30))
        self.assertEqual((await c.post("/api/v1/auth/login", json={"username": name, "password": PW, "code": code})).status_code, 200)
        return c

    async def case_with_check(self, sources, states):
        case_id, check_id = uuid.uuid4(), uuid.uuid4()
        async with await db._connect() as conn:
            await conn.execute(
                "INSERT INTO evidence_cases(id,input_hash,specification,graph,content_hash) VALUES (%s,'h','{}',%s::jsonb,'c')",
                (case_id, json.dumps(graph(*sources))),
            )
            await conn.execute(
                "INSERT INTO case_checks(id,case_id,input_hash,specification,report,content_hash) VALUES (%s,%s,'h','{}',%s::jsonb,'c')",
                (check_id, case_id, json.dumps(report(states))),
            )
            await conn.commit()
        return str(case_id), str(check_id)

    async def test_two_people_two_families_verifies(self):
        maker, checker = await self.user("maker"), await self.user("checker")
        case_id, check_id = await self.case_with_check(["http_gateway", "wazuh"], ["consistent", "consistent"])
        body = {"case_id": case_id, "check_id": check_id, "rationale": "gateway request and host alert agree"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as glass:
            r = await glass.post("/api/v1/evidence-signoffs", json=body, headers={"X-Operation-Key": "break-glass-key"})
        self.assertEqual(r.status_code, 403)  # the shared key is not a named person

        r = await maker.post("/api/v1/evidence-signoffs", json=body, headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        s = r.json()
        self.assertEqual((s["outcome"], s["families"], s["maker_username"]), ("awaiting_checker", ["gateway", "host"], "maker"))
        self.assertNotIn("maker_user_id", s)

        verdict = {"verdict": "confirmed", "rationale": "re-read both sources independently"}
        self_check = await maker.post(f"/api/v1/evidence-signoffs/{s['id']}/check", json=verdict, headers=H)
        self.assertEqual(self_check.status_code, 403)
        r = await checker.post(f"/api/v1/evidence-signoffs/{s['id']}/check", json=verdict, headers=H)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["outcome"], "independently_verified")
        again = await checker.post(f"/api/v1/evidence-signoffs/{s['id']}/check", json=verdict, headers=H)
        self.assertEqual(again.status_code, 409)
        listed = (await maker.get(f"/api/v1/evidence-signoffs?case_id={case_id}")).json()
        self.assertEqual([x["outcome"] for x in listed], ["independently_verified"])

    async def test_single_family_is_only_limited(self):
        maker, checker = await self.user("maker"), await self.user("checker")
        case_id, check_id = await self.case_with_check(["http_gateway", "crowdsec"], ["consistent", "consistent"])
        s = (await maker.post("/api/v1/evidence-signoffs", json={"case_id": case_id, "check_id": check_id, "rationale": "gateway log and crowdsec agree"}, headers=H)).json()
        r = await checker.post(f"/api/v1/evidence-signoffs/{s['id']}/check", json={"verdict": "confirmed", "rationale": "both are the gateway log"}, headers=H)
        self.assertEqual(r.json()["outcome"], "confirmed_limited")

    async def test_check_must_belong_to_case(self):
        maker = await self.user("maker")
        case_a, _ = await self.case_with_check(["wazuh"], ["consistent"])
        _, check_b = await self.case_with_check(["suricata"], ["consistent"])
        r = await maker.post("/api/v1/evidence-signoffs", json={"case_id": case_a, "check_id": check_b, "rationale": "mismatched check and case"}, headers=H)
        self.assertEqual(r.status_code, 404)


if __name__ == "__main__":
    unittest.main()
