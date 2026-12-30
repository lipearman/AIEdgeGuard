"""Chat about stored alerts: what is searched, what is sent out, who may ask."""

import asyncio
import json
import os
import sys
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import chat, main, retro_hunt
from app.integrations import db
from app.integrations.openai_client import LLMBudgetExceeded

NOW = datetime(2026, 12, 28, 8, 0, tzinfo=UTC)


def search(question, plan=None, earlier=()):
    turns = [{"question": q, "answer": a} for q, a in earlier]
    return chat.build_search(plan or {}, chat.Question(question=question, earlier=turns), NOW)


class SearchTests(unittest.TestCase):
    def test_model_output_is_checked_before_use(self):
        found = search("x", {"start": "junk", "end": 5, "sources": ["wazuh", "users; DROP"], "severities": "high",
                             "words": ["a", 3, "", "b", "c", "d"], "ips": ["8.8.8.8"], "cves": ["CVE-2026-1111"]})
        self.assertEqual((found.sources, found.severities, found.words), (["wazuh"], [], ["a", "b", "c"]))
        self.assertEqual((found.ips, found.cves), ([], []))  # never written in the chat: made up
        self.assertEqual((found.end, found.end - found.start), (NOW, timedelta(days=1)))

    def test_times_are_thai_and_bounded(self):
        found = search("x", {"start": "2026-12-27T00:00", "end": "2026-12-28T00:00"})
        self.assertEqual(found.start, datetime(2026, 12, 26, 17, tzinfo=UTC))
        self.assertEqual(found.end, datetime(2026, 12, 27, 17, tzinfo=UTC))
        found = search("x", {"start": "2001-01-01T00:00", "end": "2030-01-01T00:00"})
        self.assertEqual((found.end, found.end - found.start), (NOW, chat.MAX_SPAN))

    def test_identifiers_come_from_the_question_then_the_conversation(self):
        found = search("192.168.1.5 กับ cve-2026-1234 เวลา 10:20:30", {"ips": ["8.8.8.8"], "words": ["x"]})
        self.assertEqual((found.ips, found.cves, found.words), (["192.168.1.5"], ["CVE-2026-1234"], []))
        self.assertEqual(found.end - found.start, timedelta(days=30))
        found = search("แล้ว IP นี้ล่ะ", {"ips": ["8.8.8.8"]}, [("ใครโจมตี", "8.8.8.8 [A1]")])
        self.assertEqual(found.ips, ["8.8.8.8"])

    def test_like_wildcards_are_literal(self):
        self.assertEqual(chat._like("50%_a\\"), "%50\\%\\_a\\\\%")


class InForceTests(unittest.IsolatedAsyncioTestCase):
    BAN = {"type": "ban", "origin": "edgeguard-ai", "scenario": "s"}

    def test_current_state_and_end_time(self):
        found = chat.shape_in_force(
            [{**self.BAN, "value": "8.8.8.8", "duration": "1h51m14.5s"},
             {**self.BAN, "value": "7.7.7.7", "duration": "-5m"},
             {**self.BAN, "value": "9.9.9.0/24", "duration": "4m", "origin": "CAPI"},
             {**self.BAN, "value": "6.6.6.6", "duration": "100h", "origin": "CAPI"},
             {**self.BAN, "value": "CN", "duration": "1h"}],
            [{"ip": "5.5.5.5", "expires_in": 600}], ["8.8.8.8", "9.9.9.9", "7.7.7.7", "5.5.5.5"], NOW)
        self.assertEqual([(a["ip"], a["state"], a["until"]) for a in found["asked_about"]], [
            ("8.8.8.8", "blocked", "2026-12-28 16:51"), ("9.9.9.9", "blocked", "2026-12-28 15:04"),
            ("7.7.7.7", "not blocked or limited", None), ("5.5.5.5", "rate limited", "2026-12-28 15:10")])
        self.assertNotIn("6.6.6.6", json.dumps(found))
        self.assertEqual((found["count"], found["addresses_on_shared_blocklists"]), (4, 2))
        self.assertEqual(chat.shape_in_force(None, [], [], NOW)["count"], 0)  # the LAPI sends null for none

    async def test_an_unreadable_state_is_not_reported_as_unblocked(self):
        with (patch.object(chat.crowdsec_client, "list_decisions", AsyncMock(side_effect=httpx.ConnectError("x"))),
              patch.object(chat.throttle_store, "list_throttles", AsyncMock(return_value=[])), patch.object(chat.sys, "stderr")):
            found = await chat.in_force(["8.8.8.8"], NOW)
        self.assertEqual(found, {"status": "unavailable", "asked_about": []})


async def stream(reply):
    for piece in [reply] if isinstance(reply, (str, Exception)) else reply:
        if isinstance(piece, Exception):
            raise piece
        yield piece


class ReplyTests(unittest.IsolatedAsyncioTestCase):
    async def steps(self, *replies):
        """The steps shown and the model calls made; a reply is a list of pieces or an error."""
        model, seen = Mock(side_effect=[stream(r) for r in replies]), []
        with patch.object(chat.ollama_client, "stream_text", model), patch.object(chat.sys, "stderr"):
            try:
                async for step in chat._write("c"):
                    seen.append(step.get("text", step["step"]))
            except Exception as exc:  # noqa: BLE001 - the type is what is tested
                seen.append(type(exc))
        return seen, model.call_count

    async def word(self, reply, *more):
        seen, calls = await self.steps(reply, *more)
        return seen[-1], calls

    async def test_pieces_are_shown_as_they_come(self):
        self.assertEqual(await self.steps([" ", "a", "b [A1]"]), ([" a", "b [A1]", "ab [A1]"], 1))
        # JSON is held back until it is whole; a broken stream starts over.
        self.assertEqual(await self.steps(['{"ans', 'wer": "ok"}']), (["ok"], 1))
        self.assertEqual(await self.steps(["half", ValueError("cut")], ["ok"]), (["half", "restart", "ok", "ok"], 2))

    async def test_prose_and_json_replies_are_both_read(self):
        for reply in ("ok", " ok\n", '{"answer": "ok"}', '```json\n{"answer": "ok"}\n```'):
            self.assertEqual(await self.word(reply), ("ok", 1))

    async def test_an_empty_reply_is_asked_for_once_more(self):
        self.assertEqual(await self.word("", "ok"), ("ok", 2))
        self.assertEqual(await self.word("{}", " "), (ValueError, 2))

    async def test_budget_and_network_errors_are_not_repeated(self):
        for error in (LLMBudgetExceeded("x"), httpx.ConnectError("x")):
            self.assertEqual(await self.word(error), (type(error), 1))


DONE = [{"step": "found", "matching": 3, "read": 2}, {"step": "text", "text": "ตอบ"}, {"step": "done", "result": {"answer": "ตอบ"}}]


async def played(steps):
    for step in steps:
        if isinstance(step, Exception):
            raise step
        yield step


class AccessTests(unittest.IsolatedAsyncioTestCase):
    async def post(self, body, key=True, **patches):
        headers = {"X-Operation-Key": "k"} if key else {}
        with (
            patch.object(main.settings, "operation_key", "k"),
            patch.object(chat.identity, "audit", AsyncMock()),
            patch.object(chat, "_count_question", patches.get("count", AsyncMock())),
            patch.object(chat, "steps", Mock(side_effect=lambda *_: played(patches.get("steps", DONE)))) as steps,
        ):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
                return await client.post("/api/v1/chat", json=body, headers=headers | patches.get("headers", {})), steps

    async def test_login_is_needed_and_input_is_bounded(self):
        response, steps = await self.post({"question": "x"}, key=False)
        self.assertEqual(response.status_code, 403)
        steps.assert_not_called()
        self.assertEqual((await self.post({"question": "x"}))[0].status_code, 200)
        turn = {"question": "q", "answer": "a"}
        for bad in ({"question": " "}, {"question": "x" * 501}, {"question": "x", "earlier": [turn] * 5}):
            self.assertEqual((await self.post(bad))[0].status_code, 422)

    async def test_failures_say_what_happened(self):
        for error, status in ((LLMBudgetExceeded("x"), 429), (httpx.ConnectError("x"), 502),
                              (TimeoutError(), 504), (ValueError("x"), 502)):
            response, _ = await self.post({"question": "x"}, steps=[DONE[0], error])
            self.assertEqual(response.status_code, status)

    async def test_the_page_gets_the_steps_and_others_the_result(self):
        self.assertEqual((await self.post({"question": "x"}))[0].json(), {"answer": "ตอบ"})
        ask = {"headers": {"Accept": "application/x-ndjson"}}
        response, _ = await self.post({"question": "x"}, **ask)
        self.assertEqual([json.loads(x) for x in response.text.splitlines()], DONE)
        with patch.object(chat.sys, "stderr"):
            for error, status in ((TimeoutError(), 504), (RuntimeError("secret"), 500)):
                response, _ = await self.post({"question": "x"}, steps=[*DONE[:2], error], **ask)
                last = json.loads(response.text.splitlines()[-1])
                self.assertEqual((response.status_code, last["step"], last["status"]), (200, "error", status))
                self.assertNotIn("secret", response.text)

    async def test_a_reader_who_leaves_stops_the_work(self):
        stopped = asyncio.Event()

        async def slow(*_):
            try:
                yield DONE[0]
                await asyncio.sleep(60)
            finally:
                stopped.set()

        with patch.object(chat, "steps", slow):
            reader = chat._follow(chat.Question(question="x"))
            await anext(reader)
            await reader.aclose()
            await asyncio.wait_for(stopped.wait(), 2)
        self.assertFalse(chat._busy.locked())

    async def test_daily_question_limit(self):
        client = AsyncMock()
        client.__aenter__.return_value = client
        with (patch.object(chat.aioredis, "from_url", return_value=client),
              patch.object(chat.settings, "chat_daily_limit", 2)):
            client.incr.return_value = 2
            await chat._count_question()
            client.incr.return_value = 3
            with self.assertRaises(chat.HTTPException) as caught:
                await chat._count_question()
        self.assertEqual(caught.exception.status_code, 429)


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test database not configured")
class AnswerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        dsn = os.environ["EDGEGUARD_TEST_DATABASE_URL"]
        if not dsn.endswith("/edgeguard_test"):
            raise RuntimeError("isolated DB required")
        change = patch.object(db.settings, "database_url", dsn)
        change.start()
        self.addCleanup(change.stop)
        await db.init_schema()
        await retro_hunt.init_schema()
        skipped = {"execution_provenance": {"execution": "skipped_own_infrastructure"}, "attack_type": "Own"}
        async with await db._connect() as conn:
            await conn.execute("TRUNCATE incidents, decisions, campaigns, cve_mentions")
            for name, source, severity, ip, reason, analysis, age in (
                ("c-900001", "crowdsec", "medium", "8.8.8.8", "probe on secret-host-name",
                 {"attack_type": "Web Probe", "reasoning": "8.8.8.8 asked for /.env on 192.168.1.9"}, 1),
                ("c-900002", "crowdsec", "high", "9.9.9.9", "x", {"attack_type": "SQL Injection", "reasoning": "union"}, 2),
                ("s-900003", "suricata", "low", "172.21.0.4", "x", skipped, 3),
                ("t-900004", "trivy", "high", "", "secret-app-name", {"attack_type": "Vulnerable Software"}, 4),
                ("c-900005", "crowdsec", "high", "8.8.8.8", "old", {"attack_type": "Web Probe"}, 24 * 10),
            ):
                cur = await conn.execute(
                    """INSERT INTO incidents(alert_id,source,kind,severity,source_ip,reason,event,analysis,created_at)
                       VALUES (%s,%s,'k',%s,%s,%s,'{}',%s,%s) RETURNING id""",
                    (name, source, severity, ip, reason, json.dumps(analysis), NOW - timedelta(hours=age)))
                if source == "trivy":
                    await conn.execute("INSERT INTO cve_mentions VALUES ('CVE-2026-1234', %s)", await cur.fetchone())
            await conn.execute(
                """INSERT INTO decisions(incident_alert_id,action,target,policy_verdict,status,created_at,executed_at,duration_seconds)
                   VALUES ('c-900001','temporary_ip_block','8.8.8.8','allow','executed',%s,%s,3600)""",
                (NOW - timedelta(hours=1), NOW - timedelta(hours=1)))
            await conn.commit()

    async def ask(self, question, plan=None, reply="ok"):
        planner, writer = AsyncMock(return_value=plan or {}), Mock(side_effect=lambda *_: stream(reply))
        bans = AsyncMock(return_value=[{"type": "ban", "origin": "edgeguard-ai", "value": "8.8.8.8", "duration": "30m"}])
        with (patch.object(chat.ollama_client, "chat_json", planner), patch.object(chat.ollama_client, "stream_text", writer),
              patch.object(chat.crowdsec_client, "list_decisions", bans),
              patch.object(chat.throttle_store, "list_throttles", AsyncMock(return_value=[]))):
            result = [step async for step in chat.steps(chat.Question(question=question), NOW)][-1]["result"]
        return result, "\n".join(call.args[1] for call in planner.await_args_list + writer.call_args_list)

    async def test_numbers_come_from_the_database_and_names_stay_here(self):
        result, sent = await self.ask("วันนี้มีอะไรบ้าง", reply="8.8.8.8 [A1]")
        self.assertEqual((result["matching"], result["unsupported"]), (4, []))
        # The blocked one first, then by severity, our own machines last.
        self.assertEqual([a["alert_id"] for a in result["alerts"]], ["c-900001", "t-900004", "c-900002", "s-900003"])
        self.assertEqual(result["alerts"][0]["outcome"], "contained")
        data = json.loads(sent.splitlines()[-1])["data"]
        self.assertEqual((data["totals"]["our_own_machines"], data["totals"]["by_severity"]),
                         (1, {"high": 2, "medium": 1, "low": 1}))
        self.assertEqual(data["totals"]["from_outside"], {"alerts": 2, "addresses": 2, "top": [
            {"ip": "8.8.8.8", "alerts": 1}, {"ip": "9.9.9.9", "alerts": 1}]})
        self.assertEqual(data["responses_in_this_period"]["counts"],
                         [{"action": "temporary_ip_block", "status": "executed", "count": 1}])
        self.assertEqual((data["now"], data["in_force_now"]["list"][0]["until"]), ("2026-12-28 15:00", "2026-12-28 15:30"))
        self.assertEqual(data["alerts"][0]["time"], "2026-12-28 14:00")
        for hidden in ("secret-host-name", "secret-app-name", "192.168.1.9", "172.21.0.4", "c-900001"):
            self.assertNotIn(hidden, sent)

    async def test_each_filter_narrows_the_search(self):
        for question, plan, expected in (
            ("8.8.8.8 ทำอะไร", {}, {"c-900001", "c-900005"}),
            ("CVE-2026-1234", {}, {"t-900004"}),
            ("ดู c-900005 ให้หน่อย", {}, {"c-900005"}),
            ("ถาม http2 บ้าง", {"sources": ["suricata"]}, {"s-900003"}),
            ("x", {"severities": ["high"]}, {"c-900002", "t-900004"}),
            ("x", {"words": ["sql injection"]}, {"c-900002"}),
            ("x", {"words": ["100%"]}, set()),
        ):
            result, _ = await self.ask(question, plan)
            self.assertEqual({a["alert_id"] for a in result["alerts"]}, expected, question)

    async def test_invented_references_are_reported(self):
        result, _ = await self.ask("x", reply="7.7.7.7 ใช้ CVE-2026-9999 [A1-A9] A100")
        self.assertEqual(set(result["unsupported"]), {"7.7.7.7", "CVE-2026-9999", "[A9]"})


if __name__ == "__main__":
    unittest.main()
