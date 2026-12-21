"""CrowdSec client: tokens that LAPI invalidates early."""

import unittest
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


if __name__ == "__main__":
    unittest.main()
