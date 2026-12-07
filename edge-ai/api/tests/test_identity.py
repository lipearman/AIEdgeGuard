"""Named accounts: password + TOTP, roles, sessions, CSRF, lockout, break-glass."""

import asyncio
import base64
import os
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
from app import identity, main
from app.integrations import db

PW = "correct horse battery"
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()


def client():
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test")


class Primitives(unittest.TestCase):
    def test_totp_matches_rfc6238_vectors(self):
        # RFC 6238 SHA1 vectors, truncated to 6 digits
        for t, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924")):
            self.assertEqual(identity.totp_code(RFC_SECRET, t // 30), code)

    def test_totp_window_and_replay(self):
        now = 1234567890
        step = now // 30
        code = identity.totp_code(RFC_SECRET, step)
        self.assertEqual(identity.verify_totp(RFC_SECRET, code, now, 0), step)
        self.assertEqual(identity.verify_totp(RFC_SECRET, code, now + 30, 0), step)  # 1 step skew
        self.assertIsNone(identity.verify_totp(RFC_SECRET, code, now + 90, 0))  # too old
        self.assertIsNone(identity.verify_totp(RFC_SECRET, code, now, step))  # replay
        self.assertIsNone(identity.verify_totp(RFC_SECRET, "12345", now, 0))
        self.assertIsNone(identity.verify_totp(RFC_SECRET, "abcdef", now, 0))

    def test_password_hash(self):
        stored = identity.hash_password(PW)
        self.assertTrue(stored.startswith("scrypt$"))
        self.assertTrue(identity.verify_password(PW, stored))
        self.assertFalse(identity.verify_password(PW + "x", stored))
        self.assertFalse(identity.verify_password(PW, stored[:-4] + "AAAA"))
        self.assertFalse(identity.verify_password(PW, "garbage"))
        self.assertNotEqual(stored, identity.hash_password(PW))  # salted

    def test_roles_and_input_rules(self):
        self.assertTrue(identity.role_at_least("admin", "responder"))
        self.assertTrue(identity.role_at_least("responder", "analyst"))
        self.assertFalse(identity.role_at_least("analyst", "responder"))
        self.assertFalse(identity.role_at_least("root", "viewer"))
        self.assertEqual(identity.check_username(" Alice.Ops "), "alice.ops")
        for bad in ("a", "-x", "x y", "a" * 41, "ผู้ใช้"):
            with self.assertRaises(ValueError):
                identity.check_username(bad)
        with self.assertRaises(ValueError):
            identity.check_password("short")

    def test_auth_label(self):
        token = identity._current.set(identity.Principal("alice", "analyst", "session", "u1"))
        try:
            self.assertEqual(identity.auth_label(), "user_session_totp:alice")
        finally:
            identity._current.reset(token)
        with patch.object(identity.settings, "operation_key", "k"):
            self.assertEqual(identity.auth_label(), "shared_operation_key")
        with patch.object(identity.settings, "operation_key", ""):
            self.assertEqual(identity.auth_label("development_ungated"), "development_ungated")


class Gate(unittest.IsolatedAsyncioTestCase):
    """The gate without a database: sessions are patched in."""

    async def asyncSetUp(self):
        for p in (
            patch.object(main.settings, "operation_key", "break-glass-key"),
            patch.object(identity, "audit", AsyncMock()),
        ):
            p.start()
            self.addCleanup(p.stop)

    def as_user(self, role):
        principal = identity.Principal("alice", role, "session", "11111111-1111-1111-1111-111111111111")
        p = patch.object(identity, "session_principal", AsyncMock(return_value=principal))
        p.start()
        self.addCleanup(p.stop)

    async def test_no_login_is_read_only(self):
        async with client() as c:
            self.assertEqual((await c.post("/api/v1/auth/verify")).status_code, 403)
            self.assertEqual((await c.post("/api/v1/decisions/1/approve")).status_code, 403)
            me = (await c.get("/api/v1/auth/me")).json()
        self.assertEqual(me, {"authenticated": False, "gate": True})

    async def test_break_glass_key_is_admin_and_audited(self):
        async with client() as c:
            r = await c.post("/api/v1/auth/verify", headers={"X-Operation-Key": "break-glass-key"})
            me = await c.get("/api/v1/auth/me", headers={"X-Operation-Key": "break-glass-key"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(me.json()["method"], "break_glass")
        self.assertFalse(me.json()["named"])
        identity.audit.assert_awaited()
        self.assertEqual(identity.audit.await_args.args[0], "break_glass_write")

    async def test_session_writes_need_csrf_header(self):
        self.as_user("analyst")
        async with client() as c:
            c.cookies.set(identity.COOKIE, "token")
            without = await c.post("/api/v1/auth/verify")
            with_header = await c.post("/api/v1/auth/verify", headers={identity.CSRF_HEADER: "1"})
        self.assertEqual(without.status_code, 403)
        self.assertIn("X-EdgeGuard-Request", without.text)
        self.assertEqual(with_header.status_code, 200)

    async def test_roles_are_enforced(self):
        self.as_user("viewer")
        h = {identity.CSRF_HEADER: "1"}
        async with client() as c:
            c.cookies.set(identity.COOKIE, "token")
            viewer = await c.post("/api/v1/auth/verify", headers=h)
        self.assertEqual(viewer.status_code, 403)
        self.assertIn("needs 'analyst'", viewer.text)

        self.as_user("analyst")
        async with client() as c:
            c.cookies.set(identity.COOKIE, "token")
            approve = await c.post("/api/v1/decisions/1/approve", headers=h)
            throttle = await c.post("/api/v1/throttles/203.0.113.9/remove", headers=h)
        self.assertEqual(approve.status_code, 403)
        self.assertEqual(throttle.status_code, 403)

    async def test_bad_cookie_falls_back_to_read_only(self):
        with patch.object(identity, "session_principal", AsyncMock(return_value=None)):
            async with client() as c:
                c.cookies.set(identity.COOKIE, "stale")
                r = await c.post("/api/v1/auth/verify", headers={identity.CSRF_HEADER: "1"})
        self.assertEqual(r.status_code, 403)


@unittest.skipUnless(os.getenv("EDGEGUARD_TEST_DATABASE_URL"), "isolated test DB not configured")
class Accounts(unittest.IsolatedAsyncioTestCase):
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
            await conn.execute("TRUNCATE edgeguard_sessions, edgeguard_auth_audit, edgeguard_users CASCADE")
            await conn.commit()

    async def login(self, c, user, secret, password=PW, step_offset=0):
        code = identity.totp_code(secret, int(time.time() // 30) + step_offset)
        return await c.post("/api/v1/auth/login", json={"username": user, "password": password, "code": code})

    async def test_login_session_logout(self):
        alice = await identity.create_user("alice", PW, "analyst")
        async with client() as c:
            r = await self.login(c, "Alice", alice["totp_secret"])
            self.assertEqual(r.status_code, 200, r.text)
            self.assertEqual(r.json()["role"], "analyst")
            self.assertIn("httponly", r.headers["set-cookie"].lower())
            self.assertIn("samesite=strict", r.headers["set-cookie"].lower())
            me = (await c.get("/api/v1/auth/me")).json()
            self.assertEqual((me["username"], me["method"], me["named"]), ("alice", "session", True))
            ok = await c.post("/api/v1/auth/verify", headers={identity.CSRF_HEADER: "1"})
            self.assertEqual(ok.status_code, 200)
            out = await c.post("/api/v1/auth/logout", headers={identity.CSRF_HEADER: "1"})
            self.assertEqual(out.status_code, 200)
            # the old cookie value no longer works even if replayed
            self.assertFalse((await c.get("/api/v1/auth/me")).json()["authenticated"])
        async with await db._connect() as conn:
            events = [r[0] for r in await (await conn.execute(
                "SELECT event FROM edgeguard_auth_audit ORDER BY id")).fetchall()]
        self.assertEqual(events, ["user_created", "login_ok", "logout"])

    async def test_code_replay_wrong_password_and_lockout(self):
        bob = await identity.create_user("bob", PW, "responder")
        async with client() as c:
            self.assertEqual((await self.login(c, "bob", bob["totp_secret"])).status_code, 200)
        async with client() as c:  # same code again = replay
            self.assertEqual((await self.login(c, "bob", bob["totp_secret"])).status_code, 403)
            for _ in range(identity.MAX_FAILURES - 1):
                r = await self.login(c, "bob", bob["totp_secret"], password="wrong password!!")
                self.assertEqual(r.status_code, 403)
            locked = await self.login(c, "bob", bob["totp_secret"], step_offset=1)
            self.assertEqual(locked.status_code, 429)
            self.assertEqual((await self.login(c, "nobody", bob["totp_secret"])).status_code, 403)

    async def test_disable_ends_sessions_and_audit_is_append_only(self):
        carol = await identity.create_user("carol", PW, "admin")
        async with client() as c:
            self.assertEqual((await self.login(c, "carol", carol["totp_secret"])).status_code, 200)
            async with await db._connect() as conn:
                await conn.execute("UPDATE edgeguard_users SET disabled=true WHERE username='carol'")
                await conn.commit()
            self.assertFalse((await c.get("/api/v1/auth/me")).json()["authenticated"])
        with self.assertRaises(psycopg.errors.RaiseException):
            async with await db._connect() as conn:
                await conn.execute("UPDATE edgeguard_auth_audit SET event='x'")
        with self.assertRaises(psycopg.errors.UniqueViolation):
            await identity.create_user("carol", PW, "viewer")


if __name__ == "__main__":
    unittest.main()
