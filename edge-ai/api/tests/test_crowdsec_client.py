"""CrowdSec client: tokens that LAPI invalidates early."""

import json
import unittest
from datetime import UTC, datetime
from unittest.mock import patch

import httpx

from app.integrations import crowdsec_client


class Lapi(httpx.AsyncBaseTransport):
    def __init__(self, valid):
        self.valid, self.logins, self.seen = valid, 0, []

    async def handle_async_request(self, request):
        if request.url.path.endswith("/login"):
            self.logins += 1
            return httpx.Response(200, json={"token": f"token-{self.logins}"})
        token = request.headers["Authorization"].removeprefix("Bearer ")
        self.seen.append(token)
        return httpx.Response(200 if token in self.valid else 401, json=[])


class CrowdsecTokenTests(unittest.IsolatedAsyncioTestCase):
    async def call(self, lapi):
        real = httpx.AsyncClient
        with (
            patch.object(crowdsec_client, "_token", "old"),
            patch.object(crowdsec_client, "_token_exp", float("inf")),
            patch.object(
                crowdsec_client.httpx, "AsyncClient", lambda **k: real(transport=lapi, **k)
            ),
        ):
            return await crowdsec_client.list_alerts()

    async def test_expired_token_is_renewed_once(self):
        lapi = Lapi({"token-1"})
        self.assertEqual(await self.call(lapi), [])
        self.assertEqual((lapi.logins, lapi.seen), (1, ["old", "token-1"]))

    async def test_refused_login_is_not_repeated(self):
        lapi = Lapi(set())
        with self.assertRaises(httpx.HTTPStatusError):
            await self.call(lapi)
        self.assertEqual((lapi.logins, len(lapi.seen)), (1, 2))

    async def test_a_block_lasts_as_long_as_approved(self):
        """The LAPI sets the end of a decision to stop_at + duration."""
        sent = []

        async def handle(request):
            sent.append(json.loads(request.content)[0])
            return httpx.Response(201, json=["1"])

        real = httpx.AsyncClient
        with (
            patch.object(crowdsec_client, "_token", "t"),
            patch.object(crowdsec_client, "_token_exp", float("inf")),
            patch.object(
                crowdsec_client.httpx, "AsyncClient",
                lambda **k: real(transport=httpx.MockTransport(handle), **k),
            ),
        ):
            await crowdsec_client.add_decision("203.0.113.7", 3600, "test")
        stop = datetime.fromisoformat(sent[0]["stop_at"])
        self.assertEqual(sent[0]["decisions"][0]["duration"], "3600s")
        self.assertLess(abs((stop - datetime.now(UTC)).total_seconds()), 30)
        self.assertLess(datetime.fromisoformat(sent[0]["start_at"]), stop)


if __name__ == "__main__":
    unittest.main()
