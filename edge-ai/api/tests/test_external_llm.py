"""External LLM: what may leave the machine, how often, and how failures end."""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from pydantic import SecretStr

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import triage, worker
from app.agents import analysis
from app.config import settings
from app.integrations import ollama_client, openai_client
from app.redaction import redact, redact_text

KEY = "fixture-key-never-logged"
ANSWER = {
    "attack_type": "Probe",
    "severity": "low",
    "confidence": 0.5,
    "reasoning": "fixture",
    "needs_human_review": True,
    "recommended_action": {"action_type": "none"},
}


def external(**extra):
    values = {
        "llm_provider": "openai",
        "llm_base_url": "https://llm.example/v1",
        "llm_api_key": SecretStr(KEY),
        "llm_model": "fixture/model",
        "llm_redact_networks": "2403:6200:8850:1857::/64",
        "llm_min_interval_seconds": 0,  # pacing has its own tests
        **extra,
    }
    return patch.multiple(settings, **values)


class RedactionTests(unittest.TestCase):
    def test_secrets_in_text_are_removed(self):
        secrets = {
            "password=Hunter2xyz&a=1": "Hunter2xyz",
            '{"password": "p w d"}': "p w d",
            "{'api_key': 'abc123'}": "abc123",
            "Authorization: Basic dXNlcjpwYXNz": "dXNlcjpwYXNz",
            "Cookie: sid=1234; theme=dark": "1234",
            "GET /x?access_token=zzz999 HTTP/1.1": "zzz999",
            "token%3Dsecretvalue": "secretvalue",
            "bearer eyJhbGciOi.eyJzdWIiOi.c2ln": "eyJ",
            "postgresql://bob:s3cr3t@db/x": "s3cr3t",
            "mail somchai@example.co.th now": "somchai",
            "q=somchai%40example.com": "somchai",
            "id 1-1037-02071-81-2": "02071",
            "card 4111 1111 1111 1111": "4111",
            "tel 0812345678": "0812345678",
            "sk 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b": "9f86d081",
            "ssh from 192.168.1.28 port 22": "192.168.1.28",
            "peer 100.69.7.7": "100.69.7.7",
            "src fd7a:115c:a1e0::cf2d:708": "fd7a",
            "src ::ffff:10.0.0.5": "10.0.0.5",
            "host ai-edge-server.tail923b9a.ts.net": "tail923b9a",
            "/home/somchai/.ssh/id": "somchai",
            "C:\\Users\\somchai\\x": "somchai",
            "mac 74:d4:35:7b:eb:45": "74:d4",
            "Remote Logon Detected - User:\\\\somchai - NTLM": "somchai",
            "PROPFIND /remote.php/dav/files/somchai/": "somchai",
        }
        for text, secret in secrets.items():
            with self.subTest(text=text):
                self.assertNotIn(secret, redact_text(text))

    def test_own_public_prefix_is_hidden_only_when_configured(self):
        text = "from 2403:6200:8850:1857:76d4:35ff:fe7b:eb45"
        with external():
            self.assertNotIn("2403", redact_text(text))

    def test_attack_evidence_survives(self):
        for text in (
            "GET /rest/products/search?q=' UNION SELECT 1,2,3--",
            "/cgi-bin/.%2e/.%2e/etc/passwd",
            "<script>alert(1)</script>",
            "ET SCAN Nmap from 45.83.64.1 at 2026-12-13T05:42:15.596124+00:00",
            "crowdsecurity/vpatch-CVE-2024-4577 T1190",
            "{{7*7}} ;id",
        ):
            with self.subTest(text=text):
                self.assertEqual(redact_text(text), text)

    def test_raw_captures_and_identities_are_dropped_from_events(self):
        event = {
            "alert": {"signature": "ET SCAN", "signature_id": 1},
            "payload": "cmF3",
            "payload_printable": "raw",
            "packet": "raw",
            "http": {"url": "/a", "http_request_body": "raw", "request_headers": [{"name": "X", "value": "raw"}]},
            "agent": {"id": "001", "name": "raw", "ip": "8.8.8.8"},
            "data": {"srcuser": "raw", "dstuser": "raw", "sessionId": "raw", "srcip": "45.83.64.1"},
            "full_log": "raw",
            "meta": [{"key": "cookie", "value": "raw"}, {"key": "target_uri", "value": "/.env"}],
        }
        out = redact(event)
        text = json.dumps(out)
        self.assertNotIn("cmF3", text)
        self.assertNotIn('"raw"', text)
        self.assertNotIn("8.8.8.8", text)
        self.assertEqual(out["data"]["srcip"], "45.83.64.1")
        self.assertEqual(out["meta"][1]["value"], "/.env")
        self.assertEqual(redact(out), out)

    def test_redaction_is_stable(self):
        text = "{'token': 'abc', \"cookie\": \"x\"} Cookie: a=b\npassword=1 10.0.0.1 a@b.co"
        once = redact_text(text)
        self.assertEqual(redact_text(once), once)


class Transport:
    """Captures the request the client would send."""

    def __init__(self, response):
        self.response, self.requests = response, []

    def client(self, **kwargs):
        def handle(request):
            self.requests.append(request)
            return self.response(request) if callable(self.response) else self.response

        kwargs["transport"] = httpx.MockTransport(handle)
        return REAL_CLIENT(**kwargs)


REAL_CLIENT = httpx.AsyncClient


def reply(content, **extra):
    return httpx.Response(
        200, json={"model": "served", "choices": [{"message": {"content": content}}]}, **extra
    )


class ClientTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        openai_client._cooldown_until = 0.0
        openai_client._catalog = (0.0, [])
        self.addCleanup(setattr, openai_client, "_cooldown_until", 0.0)

    async def call(self, transport, spend=None):
        with (
            external(),
            patch.object(openai_client.httpx, "AsyncClient", transport.client),
            patch.object(openai_client, "_spend", spend or AsyncMock()),
        ):
            return await ollama_client.chat_json(
                "system", "password=hunter2 from 10.1.2.3", operator=False
            )

    async def test_request_is_redacted_and_result_parsed(self):
        transport = Transport(reply("```json\n" + json.dumps(ANSWER) + "\n```"))
        result = await self.call(transport)
        request = transport.requests[0]
        self.assertEqual(str(request.url), "https://llm.example/v1/chat/completions")
        self.assertNotIn(b"hunter2", request.content)
        self.assertNotIn(b"10.1.2.3", request.content)
        self.assertEqual(result["attack_type"], "Probe")
        self.assertTrue(result["_edgeguard_runtime"]["input_redacted"])
        self.assertNotIn(KEY, json.dumps(result))

    async def test_a_prose_reply_is_redacted_counted_and_not_forced_to_json(self):
        transport, spend = Transport(reply("plain words")), AsyncMock()
        with (
            external(),
            patch.object(openai_client.httpx, "AsyncClient", transport.client),
            patch.object(openai_client, "_spend", spend),
        ):
            text = await ollama_client.chat_text("system", "password=hunter2 from 10.1.2.3")
        sent = transport.requests[0].content
        self.assertEqual((text, spend.await_count), ("plain words", 1))
        self.assertNotIn(b"response_format", sent)
        self.assertNotIn(b"hunter2", sent)
        self.assertNotIn(b"10.1.2.3", sent)

    async def test_no_request_when_budget_is_spent(self):
        transport = Transport(reply("{}"))
        spend = AsyncMock(side_effect=openai_client.LLMBudgetExceeded("x"))
        with self.assertRaises(openai_client.LLMBudgetExceeded):
            await self.call(transport, spend)
        self.assertEqual(transport.requests, [])

    async def test_unreachable_counter_sends_nothing(self):
        transport = Transport(reply("{}"))
        with (
            external(redis_url="redis://127.0.0.1:1/0"),
            patch.object(openai_client.httpx, "AsyncClient", transport.client),
            self.assertRaises(openai_client.LLMBudgetExceeded),
        ):
            await ollama_client.chat_json("s", "u")
        self.assertEqual(transport.requests, [])

    async def test_unattended_calls_leave_the_operator_reserve(self):
        class Redis:
            used = 160

            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return None

            async def incr(self, _):
                Redis.used += 1
                return Redis.used

            async def decr(self, _):
                Redis.used -= 1

            async def expire(self, *_):
                return True

        with (
            external(llm_daily_limit=200, llm_operator_reserve=40, llm_tools_reserve=30),
            patch.object(openai_client.aioredis, "from_url", lambda *a, **k: Redis()),
        ):
            with self.assertRaises(openai_client.LLMBudgetExceeded):
                await openai_client._spend(operator=False)
            self.assertEqual(Redis.used, 160)
            with self.assertRaises(openai_client.LLMBudgetExceeded):
                await openai_client._spend(operator=False, tool_finding=True)
            await openai_client._spend(operator=True)
            # Logs stop at 130, scanner findings may go on to 160.
            Redis.used = 130
            with self.assertRaises(openai_client.LLMBudgetExceeded):
                await openai_client._spend(operator=False)
            await openai_client._spend(operator=False, tool_finding=True)
            self.assertEqual(Redis.used, 131)

    async def test_failure_pauses_calls_and_hides_key(self):
        transport = Transport(httpx.Response(401, json={"error": "bad key"}))
        with patch.object(settings, "redis_url", "redis://127.0.0.1:1/0"):
            with self.assertRaises(httpx.HTTPStatusError) as caught:
                await self.call(transport)
            self.assertNotIn(KEY, str(caught.exception))
            with self.assertRaises(httpx.ConnectError):
                await self.call(transport)
        self.assertEqual(len(transport.requests), 1)

    async def test_plain_http_or_missing_key_is_refused(self):
        for change in (
            {"llm_base_url": "http://llm.example/v1"},
            {"llm_api_key": SecretStr("")},
            {"llm_model": ""},
        ):
            with external(**change), self.assertRaises(openai_client.LLMConfigError):
                await ollama_client.chat_json("s", "u")

    async def test_stream(self):
        lines = [
            {"choices": [{"delta": {"content": "สรุป"}}]},
            {"choices": [{"delta": {}, "finish_reason": "stop"}]},
        ]
        body = "".join(f"data: {json.dumps(x)}\n\n" for x in lines)
        for text, good in ((body + "data: [DONE]\n\n", True), (body.split("\n\n")[0] + "\n\n", False)):
            transport = Transport(httpx.Response(200, text=text))
            with (
                external(),
                patch.object(openai_client.httpx, "AsyncClient", transport.client),
                patch.object(openai_client, "_spend", AsyncMock()),
            ):
                stream = triage.ollama_tokens({"payload": {"ip": "10.0.0.1"}}, "m", "th")
                if good:
                    self.assertEqual([x async for x in stream], ["สรุป"])
                else:
                    with self.assertRaises(ValueError):
                        [x async for x in stream]
            self.assertNotIn(b"10.0.0.1", transport.requests[0].content)


class PipelineTests(unittest.IsolatedAsyncioTestCase):
    async def test_provenance_hash_matches_what_is_sent(self):
        event = {"source_ip": "10.0.0.1", "evidence": {"payload": "raw", "flow_id": 123456789012, "x": "token=abc"}}
        with external():
            content = analysis.build_prompt(event)
            self.assertEqual(redact_text(content), content)
            self.assertEqual(analysis.provenance(event)["requested_model"], "fixture/model")
        self.assertIn("10.0.0.1", analysis.build_prompt(event))

    async def test_triage_preview_is_redacted(self):
        row = {
            "alert_id": "w-1",
            "severity": "low",
            "event": {"event": {"agent": {"id": "1", "name": "erp-db"}, "full_log": "secret line", "data": {"srcuser": "bob"}}},
        }
        with external():
            text = json.dumps(triage.evidence(row, "erp-db"))
            self.assertNotIn("erp-db", text)
            self.assertNotIn("secret line", text)
            self.assertNotIn("bob", text)
        self.assertIn("erp-db", json.dumps(triage.evidence(row)))

    async def process(self, error):
        redis, stored = AsyncMock(), AsyncMock(return_value=True)
        incident = {"source": "suricata", "kind": "ids", "severity": "low", "event": {}, "reason": "r"}
        with (
            external(learning_enabled=False),
            patch.object(worker.db, "get_incident", AsyncMock(return_value=incident)),
            patch.object(worker.db, "set_analysis", stored),
            patch.object(worker.intelligence, "event_context", AsyncMock(return_value=None)),
            patch.object(worker.knowledge, "event_context", AsyncMock(return_value=None)),
            patch.object(worker, "analyze_event", AsyncMock(side_effect=error)),
        ):
            try:
                await worker._process(redis, "1-0", {"json": '{"event_id": "a"}'})
            finally:
                self.acked = redis.xack.await_count
        return stored.await_args.args[1]

    async def test_limit_and_bad_answers_are_stored_once_for_review(self):
        for error, kind, execution in (
            (openai_client.LLMBudgetExceeded("x"), "analysis_skipped", "skipped_daily_limit"),
            (ValueError("bad json"), "analysis_failed", "invalid_answer"),
        ):
            result = await self.process(error)
            self.assertEqual(result["attack_type"], kind)
            self.assertTrue(result["needs_human_review"])
            self.assertEqual(result["recommended_action"]["action_type"], "none")
            self.assertEqual(result["execution_provenance"]["execution"], execution)
            self.assertEqual(self.acked, 1)

    async def test_own_infrastructure_source_is_not_sent_to_the_ai(self):
        for ip, sent in (("192.168.1.28", False), ("100.96.132.9", False), ("100.96.132.10", True), ("203.0.113.5", True), (None, True)):
            redis, stored, llm = AsyncMock(), AsyncMock(return_value=True), AsyncMock(side_effect=ValueError("bad"))
            incident = {"source": "suricata", "kind": "ids", "severity": "medium", "event": {}, "reason": "SSDP", "source_ip": ip}
            with (
                external(learning_enabled=False),
                patch.object(worker.db, "get_incident", AsyncMock(return_value=incident)),
                patch.object(worker.db, "set_analysis", stored),
                patch.object(worker.intelligence, "event_context", AsyncMock(return_value=None)),
                patch.object(worker.knowledge, "event_context", AsyncMock(return_value=None)),
                patch.object(worker, "analyze_event", llm),
            ):
                await worker._process(redis, "1-0", {"json": '{"event_id": "a"}'})
            self.assertEqual(llm.await_count, int(sent), ip)
            self.assertEqual(redis.xack.await_count, 1, ip)
            result = stored.await_args.args[1]
            if not sent:
                self.assertEqual(result["attack_type"], "own_infrastructure")
                self.assertFalse(result["needs_human_review"])
                self.assertEqual(result["recommended_action"]["action_type"], "none")
                self.assertEqual(result["execution_provenance"]["execution"], "skipped_own_infrastructure")

    async def test_unreadable_policy_still_sends_to_the_ai(self):
        with patch.object(worker, "load_policy", side_effect=OSError("gone")):
            self.assertFalse(worker._own_source("192.168.1.28"))

    async def test_outage_or_missing_key_keeps_the_event_queued(self):
        for error in (httpx.ConnectError("down"), openai_client.LLMConfigError("no key")):
            with self.assertRaises(type(error)):
                await self.process(error)
            self.assertEqual(self.acked, 0)


if __name__ == "__main__":
    unittest.main()


class NoLocalOllamaTests(unittest.IsolatedAsyncioTestCase):
    """With an external provider the local Ollama is never called."""

    async def test_embeddings_are_refused_without_a_request(self):
        calls = []

        class Client:
            def __init__(self, *a, **k):
                calls.append("client")

        with external(), patch.object(ollama_client.httpx, "AsyncClient", Client):
            with self.assertRaisesRegex(RuntimeError, "embedding provider"):
                await ollama_client.embed("text")
        self.assertEqual(calls, [])

    async def test_health_names_the_external_provider(self):
        from app import main

        with (
            external(),
            patch.object(ollama_client, "list_models", AsyncMock(return_value=["fixture/model"])),
            patch.object(main.crowdsec_client, "list_alerts", AsyncMock(return_value=[])),
            patch.object(main.aioredis, "from_url", side_effect=OSError("skip")),
            patch.object(main.db, "pool", None, create=True),
        ):
            status = await main.health()
        self.assertEqual(status["llm"], "ok")
        self.assertEqual(status["llm_provider"], "llm.example")
        self.assertNotIn("ollama", status)

    async def test_learning_reports_off_with_external_provider(self):
        from app import main

        with (
            external(learning_enabled=True),
            patch.object(main.db, "embedding_stats", AsyncMock(return_value={"embedded": 0, "eligible": 0})),
        ):
            stats = await main.learning_stats()
        self.assertFalse(stats["enabled"])
