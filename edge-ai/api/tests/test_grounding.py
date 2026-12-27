"""The AI may only cite identifiers that were in the evidence it was given."""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import grounding
from app.agents import analysis, decider, decision

EVIDENCE = (
    "{'source_ip': '203.0.113.7', 'uri': '/api/chat/bot/42/send', 'port': '198.51.100.2:443', "
    "'rule': {'id': 2013031}, 'msg': 'probe for CVE-2021-44228', 'v6': '2001:db8::1'}"
)
ANSWER = {
    "attack_type": "Path Traversal / Local File Inclusion",
    "severity": "high",
    "confidence": 0.95,
    "reasoning": "203.0.113.7 requested /api/chat/bot/42/send.",
    "needs_human_review": False,
    "recommended_action": {"action_type": "temporary_ip_block", "target": "source_ip"},
}


def bad(answer, evidence=EVIDENCE):
    return [c["value"] for c in grounding.check(answer, evidence)["unsupported"]]


class CheckTests(unittest.TestCase):
    def test_real_citations_pass(self):
        for text in (
            "203.0.113.7 sent /api/chat/bot/42/send. Rule 2013031 (CVE-2021-44228) fired.",
            "Traffic to 198.51.100.2, cve-2021-44228, from ::ffff:203.0.113.7 and 2001:0db8:0:0::1.",
            "It called /api/chat/bot/.../send, a normal route.",
            "Client and/or server used http://x; seen at 10:20:30, 150 requests.",
        ):
            self.assertEqual(bad({"reasoning": text}), [], text)

    def test_invented_identifiers_are_found(self):
        for text, value in (
            ("The attacker 203.0.113.70 is known.", "203.0.113.70"),
            ("From 3.0.113.7 too.", "3.0.113.7"),
            ("Exploits CVE-2021-4422.", "CVE-2021-4422"),
            ("It read /etc/shadow.", "/etc/shadow"),
            ("It called /send/.../bot now.", "/send/.../bot"),
            ("Rule 942100 matched.", "942100"),
            ("Also 2001:db8::2.", "2001:db8::2"),
        ):
            self.assertEqual(bad({"reasoning": text}), [value], text)

    def test_other_fields(self):
        self.assertEqual(bad({"reasoning_th": "มาจาก 192.0.2.9"}), ["192.0.2.9"])
        self.assertEqual(bad({"remediation": ["Patch CVE-2020-0001"]}), ["CVE-2020-0001"])
        # advice may name a file to look at; Thai prose uses "/" between words
        self.assertEqual(bad({"remediation": ["Check /etc/passwd"], "reasoning_th": "สคริปต์ /automation"}), [])

    def test_status(self):
        self.assertEqual(grounding.check({"reasoning": "Vague."}, EVIDENCE)["status"], "nothing_to_check")
        self.assertEqual(grounding.check(ANSWER, EVIDENCE)["status"], "supported")
        many = grounding.check({"reasoning": " ".join(f"192.0.2.{n}" for n in range(1, 31))}, EVIDENCE)
        self.assertEqual((many["unsupported_count"], len(many["unsupported"])), (30, 10))


class PipelineTests(unittest.IsolatedAsyncioTestCase):
    async def analyze(self, **changes):
        raw = {**json.loads(json.dumps(ANSWER)), **changes}
        event = {"source_ip": "203.0.113.7", "evidence": {"uri": "/api/chat/bot/42/send"}}
        with patch.object(analysis.ollama_client, "chat_json", AsyncMock(return_value=raw)):
            return await analysis.analyze_event(event)

    async def test_supported_answer_is_unchanged(self):
        result = await self.analyze()
        self.assertFalse(result.needs_human_review)

    async def test_invented_ip_needs_a_human(self):
        result = await self.analyze(reasoning="192.0.2.9 attacked.")
        self.assertTrue(result.needs_human_review)
        self.assertEqual(result.grounding["unsupported"], [{"kind": "ip", "value": "192.0.2.9"}])

    async def test_the_model_cannot_vouch_for_itself(self):
        result = await self.analyze(
            reasoning="192.0.2.9 attacked.", grounding={"status": "supported", "unsupported": []}
        )
        self.assertEqual(result.grounding["status"], "unsupported")

    async def decide(self, stored):
        incident = {"alert_id": "a", "analysis": stored, "source_ip": "8.8.8.8", "severity": "high", "country": "US"}
        created = AsyncMock(return_value=1)
        with (
            patch.object(decider.settings, "defense_auto_execute", True),
            patch.multiple(
                decider.db,
                list_analyzed_without_decision=AsyncMock(return_value=[incident]),
                count_recent_blocks=AsyncMock(return_value=0),
                count_known_user_hits=AsyncMock(return_value=0),
                create_decision=created,
                set_decided_by=AsyncMock(),
            ),
            patch.object(decider.defense, "execute_stored", AsyncMock(return_value={})) as execute,
        ):
            await decider.decide_pending_once()
        return created.await_args.kwargs, execute

    async def test_unsupported_claim_stops_the_automatic_block(self):
        kwargs, execute = await self.decide(ANSWER)  # stored before this check existed
        self.assertEqual(kwargs["status"], "auto_execute")
        execute.assert_awaited_once()
        claim = {"status": "unsupported", "unsupported": [{"kind": "ip", "value": "192.0.2.9"}]}
        kwargs, execute = await self.decide({**ANSWER, "grounding": claim})
        self.assertEqual(kwargs["status"], "pending_approval")
        self.assertIn("192.0.2.9", kwargs["policy_reason"])
        execute.assert_not_awaited()

    def test_own_infrastructure_still_wins(self):
        d = decision.evaluate(ANSWER["recommended_action"], "x", 0.9, "high", "172.21.0.10", unsupported_claims=["y"])
        self.assertEqual(d.verdict, "deny")


if __name__ == "__main__":
    unittest.main()
