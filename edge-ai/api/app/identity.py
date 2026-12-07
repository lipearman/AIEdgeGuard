"""Named operator accounts: roles, password + TOTP MFA, sessions, audit.

Replaces the single shared Operation Key as the normal way to change state.
The key still works as a break-glass admin login: every use is audited, and
it never counts as a named person (it cannot approve a two-person action or
sign off evidence).

Roles, lowest to highest (each includes the ones below):
  viewer     read-only (the same as not logged in; reads are public)
  analyst    reviews, labels, assets, evaluation, case checks, evidence sign-off
  responder  approve/reject responses, remove throttles, request containment
  admin      everything (accounts are managed with app.identity_cli)

Gate (same switch as before): OPERATION_KEY set = enforced. Unset = dev/tests,
writes are open and recorded as "operation_key_disabled".

Browser sessions use an HttpOnly, SameSite=Strict cookie. State-changing
requests made with the cookie must also send `X-EdgeGuard-Request: 1`, which
a cross-site form cannot add (CSRF guard).
"""

import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import sys
import time
import uuid
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from app.config import settings
from app.integrations import db

ROLES = ("viewer", "analyst", "responder", "admin")
COOKIE = "eg_session"
CSRF_HEADER = "X-EdgeGuard-Request"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SESSION_SECONDS = 12 * 3600  # absolute lifetime
IDLE_SECONDS = 2 * 3600  # expires after this long without use
MAX_FAILURES = 5
LOCK_SECONDS = 15 * 60
TOTP_STEP = 30
TOTP_DIGITS = 6
MIN_PASSWORD = 12
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,39}$")
# scrypt: 16 MiB per hash, ~50 ms on the AES CPU
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS edgeguard_users (
 id uuid PRIMARY KEY, username text NOT NULL UNIQUE,
 role text NOT NULL CHECK (role IN ('viewer','analyst','responder','admin')),
 password_hash text NOT NULL, totp_secret text NOT NULL,
 last_totp_step bigint NOT NULL DEFAULT 0,
 failed_attempts integer NOT NULL DEFAULT 0, locked_until timestamptz,
 disabled boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS edgeguard_sessions (
 token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES edgeguard_users(id),
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
 last_seen timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz,
 client_ip text NOT NULL DEFAULT '', user_agent text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS edgeguard_sessions_user ON edgeguard_sessions(user_id);
CREATE TABLE IF NOT EXISTS edgeguard_auth_audit (
 id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(),
 event text NOT NULL, username text NOT NULL DEFAULT '', user_id uuid,
 client_ip text NOT NULL DEFAULT '', detail jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS edgeguard_auth_audit_at ON edgeguard_auth_audit(at);
CREATE OR REPLACE FUNCTION reject_auth_audit_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'Authentication audit is append-only'; END; $$;
DROP TRIGGER IF EXISTS immutable_auth_audit ON edgeguard_auth_audit;
CREATE TRIGGER immutable_auth_audit BEFORE UPDATE OR DELETE ON edgeguard_auth_audit
 FOR EACH ROW EXECUTE FUNCTION reject_auth_audit_mutation();
"""


async def init_schema() -> None:
    async with await db._connect() as conn:
        await conn.execute(SCHEMA)
        await conn.commit()


# ---------------------------------------------------------------- principal


@dataclass(frozen=True)
class Principal:
    username: str
    role: str
    method: str  # "session" | "break_glass" | "ungated"
    user_id: str | None = None

    @property
    def named(self) -> bool:
        """A real, MFA-authenticated person (counts for two-person rules)."""
        return self.method == "session" and bool(self.user_id)

    def public(self) -> dict:
        return {"username": self.username, "role": self.role, "method": self.method}


BREAK_GLASS = Principal("break-glass", "admin", "break_glass")
UNGATED = Principal("ungated", "admin", "ungated")
_current: ContextVar[Principal | None] = ContextVar("edgeguard_principal", default=None)


def current() -> Principal | None:
    return _current.get()


def auth_label(ungated: str = "operation_key_disabled") -> str:
    """What authenticated the current write, for append-only audit columns.

    `ungated` keeps each module's historical wording for the dev/no-key mode.
    """
    p = current()
    if p is not None and p.method == "session":
        return f"user_session_totp:{p.username}"
    if p is not None and p.method == "ungated":
        return ungated
    return "shared_operation_key" if settings.operation_key else ungated


def role_at_least(role: str, needed: str) -> bool:
    return role in ROLES and ROLES.index(role) >= ROLES.index(needed)


# ------------------------------------------------------------ password/TOTP


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=64 << 20, dklen=32
    )
    b64 = lambda b: base64.b64encode(b).decode()
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${b64(salt)}${b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        got = hashlib.scrypt(
            password.encode(),
            salt=base64.b64decode(salt),
            n=int(n),
            r=int(r),
            p=int(p),
            maxmem=64 << 20,
            dklen=len(base64.b64decode(digest)),
        )
        return hmac.compare_digest(got, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


_DUMMY_HASH = None


def burn_password_time(password: str) -> None:
    """Same cost as a real check, so unknown usernames are not faster."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("not-a-real-password")
    verify_password(password, _DUMMY_HASH)


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_code(secret_b32: str, step: int) -> str:
    """RFC 6238 TOTP (HMAC-SHA1, 30 s, 6 digits)."""
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 10**TOTP_DIGITS:0{TOTP_DIGITS}d}"


def verify_totp(secret_b32: str, code: str, now: float, last_step: int) -> int | None:
    """Return the matched step (±1 step clock skew), refusing reused codes."""
    code = (code or "").strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    step = int(now // TOTP_STEP)
    for candidate in (step - 1, step, step + 1):
        if candidate > last_step and hmac.compare_digest(totp_code(secret_b32, candidate), code):
            return candidate
    return None


def otpauth_uri(username: str, secret_b32: str) -> str:
    return (
        f"otpauth://totp/AIEdgeGuard:{username}?secret={secret_b32}"
        f"&issuer=AIEdgeGuard&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}"
    )


def check_username(username: str) -> str:
    username = (username or "").strip().lower()
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("username: 2-40 chars, a-z 0-9 . _ - (starts with a letter or digit)")
    return username


def check_password(password: str) -> str:
    if len(password or "") < MIN_PASSWORD:
        raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
    if len(password) > 256:
        raise ValueError("password is longer than 256 characters")
    return password


# ------------------------------------------------------------------ storage


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip(request: Request) -> str:
    # The gateway writes the real client last in X-Forwarded-For.
    xff = request.headers.get("x-forwarded-for", "")
    ip = xff.split(",")[-1].strip() if xff else (request.client.host if request.client else "")
    return ip[:64]


async def audit(event: str, username: str = "", user_id=None, ip: str = "", **detail) -> None:
    """Append-only audit row; never lets an audit outage break the request."""
    try:
        async with await db._connect() as conn:
            await conn.execute(
                "INSERT INTO edgeguard_auth_audit(event,username,user_id,client_ip,detail) VALUES (%s,%s,%s,%s,%s::jsonb)",
                (event, username, user_id, ip, json.dumps(detail, default=str)),
            )
            await conn.commit()
    except Exception as exc:  # noqa: BLE001 - audit is best effort here
        sys.stderr.write(f"[identity] audit write failed ({event}): {exc}\n")


async def create_user(username: str, password: str, role: str) -> dict:
    username = check_username(username)
    check_password(password)
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    secret = new_totp_secret()
    user_id = uuid.uuid4()
    async with await db._connect() as conn:
        await conn.execute(
            "INSERT INTO edgeguard_users(id,username,role,password_hash,totp_secret) VALUES (%s,%s,%s,%s,%s)",
            (user_id, username, role, hash_password(password), secret),
        )
        await conn.commit()
    await audit("user_created", username, user_id, role=role, via="cli")
    return {"id": str(user_id), "username": username, "role": role, "totp_secret": secret}


async def _user_by_name(cur, username: str):
    await cur.execute(
        "SELECT id,username,role,password_hash,totp_secret,last_totp_step,failed_attempts,locked_until,disabled FROM edgeguard_users WHERE username=%s FOR UPDATE",
        (username,),
    )
    row = await cur.fetchone()
    if not row:
        return None
    keys = ("id", "username", "role", "password_hash", "totp_secret", "last_totp_step", "failed_attempts", "locked_until", "disabled")
    return dict(zip(keys, row))


async def login(username: str, password: str, code: str, ip: str, agent: str, now: float | None = None) -> tuple[str, Principal]:
    """Check password + TOTP; returns (session token, principal) or raises HTTPException."""
    now = time.time() if now is None else now
    try:
        username = check_username(username)
    except ValueError:
        burn_password_time(password or "")
        raise HTTPException(403, "invalid username, password or code") from None
    async with await db._connect() as conn:
        async with conn.cursor() as cur:
            user = await _user_by_name(cur, username)
            if not user or user["disabled"]:
                burn_password_time(password or "")
                await conn.rollback()
                await audit("login_failed", username, ip=ip, reason="unknown_or_disabled")
                raise HTTPException(403, "invalid username, password or code")
            locked = user["locked_until"]
            if locked and locked.timestamp() > now:
                await conn.rollback()
                await audit("login_locked", username, user["id"], ip)
                raise HTTPException(429, "account temporarily locked after repeated failures")
            password_ok = verify_password(password or "", user["password_hash"])
            step = verify_totp(user["totp_secret"], code, now, user["last_totp_step"]) if password_ok else None
            if not password_ok or step is None:
                failures = user["failed_attempts"] + 1
                lock_until = None
                if failures >= MAX_FAILURES:
                    lock_until = datetime.fromtimestamp(now + LOCK_SECONDS, UTC)
                    failures = 0
                await cur.execute(
                    "UPDATE edgeguard_users SET failed_attempts=%s, locked_until=COALESCE(%s, locked_until), updated_at=now() WHERE id=%s",
                    (failures, lock_until, user["id"]),
                )
                await conn.commit()
                await audit(
                    "login_failed",
                    username,
                    user["id"],
                    ip,
                    reason="password" if not password_ok else "totp",
                    locked=bool(lock_until),
                )
                raise HTTPException(403, "invalid username, password or code")
            token = secrets.token_urlsafe(32)
            await cur.execute(
                "UPDATE edgeguard_users SET failed_attempts=0, locked_until=NULL, last_totp_step=%s, updated_at=now() WHERE id=%s",
                (step, user["id"]),
            )
            await cur.execute(
                "INSERT INTO edgeguard_sessions(token_hash,user_id,expires_at,client_ip,user_agent) VALUES (%s,%s,%s,%s,%s)",
                (
                    token_hash(token),
                    user["id"],
                    datetime.fromtimestamp(now + SESSION_SECONDS, UTC),
                    ip,
                    (agent or "")[:300],
                ),
            )
            await conn.commit()
    await audit("login_ok", username, user["id"], ip)
    return token, Principal(username, user["role"], "session", str(user["id"]))


async def session_principal(token: str) -> Principal | None:
    if not token or len(token) > 200:
        return None
    async with await db._connect() as conn:
        cur = await conn.execute(
            """
            UPDATE edgeguard_sessions s SET last_seen = now()
              FROM edgeguard_users u
             WHERE s.token_hash = %s AND s.user_id = u.id AND s.revoked_at IS NULL
               AND s.expires_at > now() AND s.last_seen > now() - make_interval(secs => %s)
               AND NOT u.disabled
            RETURNING u.id, u.username, u.role
            """,
            (token_hash(token), IDLE_SECONDS),
        )
        row = await cur.fetchone()
        await conn.commit()
    if not row:
        return None
    return Principal(row[1], row[2], "session", str(row[0]))


async def revoke_session(token: str) -> None:
    async with await db._connect() as conn:
        await conn.execute(
            "UPDATE edgeguard_sessions SET revoked_at=now() WHERE token_hash=%s AND revoked_at IS NULL",
            (token_hash(token),),
        )
        await conn.commit()


# --------------------------------------------------------------- the gate


async def _principal(request: Request, op_key: str | None) -> Principal | None:
    token = request.cookies.get(COOKIE)
    if token:
        try:
            p = await session_principal(token)
        except Exception as exc:  # noqa: BLE001 - DB down: fall back to the key
            sys.stderr.write(f"[identity] session lookup failed: {exc}\n")
            p = None
        if p:
            return p
    if settings.operation_key and op_key and secrets.compare_digest(op_key, settings.operation_key):
        return BREAK_GLASS
    if not settings.operation_key:
        return UNGATED
    return None


def require(min_role: str):
    """FastAPI dependency: a principal with at least `min_role`, else 403."""
    if min_role not in ROLES:
        raise ValueError(min_role)

    async def dependency(
        request: Request,
        x_operation_key: str | None = Header(default=None, alias="X-Operation-Key"),
        x_edgeguard_request: str | None = Header(default=None, alias=CSRF_HEADER),
    ) -> Principal:
        p = await _principal(request, x_operation_key)
        if p is None:
            raise HTTPException(403, "login required: named account or operation key")
        if p.method == "session" and request.method not in SAFE_METHODS and x_edgeguard_request != "1":
            raise HTTPException(403, f"missing {CSRF_HEADER} header")
        if not role_at_least(p.role, min_role):
            raise HTTPException(403, f"role '{p.role}' cannot do this (needs '{min_role}')")
        _current.set(p)
        if p.method == "break_glass":
            await audit(
                "break_glass_write",
                ip=client_ip(request),
                method=request.method,
                path=request.url.path[:300],
            )
        return p

    dependency.__name__ = f"require_{min_role}"
    return dependency


# ----------------------------------------------------------------- routes

router = APIRouter(prefix="/api/v1/auth", tags=["Identity"])


class LoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(min_length=6, max_length=8)


def _secure(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    return proto == "https" or request.url.hostname is not None and request.url.hostname.endswith(".ts.net")


@router.post("/login")
async def login_route(body: LoginInput, request: Request, response: Response) -> dict:
    token, p = await login(
        body.username, body.password, body.code, client_ip(request), request.headers.get("user-agent", "")
    )
    response.set_cookie(
        COOKIE,
        token,
        max_age=SESSION_SECONDS,
        httponly=True,
        secure=_secure(request),
        samesite="strict",
        path="/",
    )
    return {"authenticated": True, **p.public(), "expires_in": SESSION_SECONDS}


@router.post("/logout")
async def logout_route(request: Request, response: Response) -> dict:
    token = request.cookies.get(COOKIE)
    if token:
        if request.headers.get(CSRF_HEADER) != "1":
            raise HTTPException(403, f"missing {CSRF_HEADER} header")
        p = await session_principal(token)
        await revoke_session(token)
        if p:
            await audit("logout", p.username, p.user_id, client_ip(request))
    response.delete_cookie(COOKIE, path="/")
    return {"authenticated": False}


@router.get("/me")
async def me_route(
    request: Request,
    x_operation_key: str | None = Header(default=None, alias="X-Operation-Key"),
) -> dict:
    p = await _principal(request, x_operation_key)
    gate = bool(settings.operation_key)
    if p is None:
        return {"authenticated": False, "gate": gate}
    return {"authenticated": True, "gate": gate, **p.public(), "named": p.named}
