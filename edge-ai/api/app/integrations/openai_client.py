"""OpenAI-compatible chat client. The only module that talks to an external LLM.

Every user message is redacted here again, whatever the caller did. Calls are
counted per UTC day in Redis; when the counter cannot be read, nothing is sent.
"""

import asyncio
import json
import re
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import httpx
import redis.asyncio as aioredis

from app.config import settings
from app.redaction import redact_text

MAX_OUTPUT_TOKENS = 4000
COOLDOWN_SECONDS = 60
MAX_PROVIDER_PAUSE_SECONDS = 86400  # never trust a Retry-After longer than a day
_cooldown_until = 0.0
_next_slot = 0.0  # monotonic time the next call may start
_pace_lock = asyncio.Lock()
_catalog: tuple[float, list[str]] = (0.0, [])


class LLMBudgetExceeded(ValueError):
    """The daily call limit is used up (or cannot be checked)."""


class LLMCoolingDown(httpx.ConnectError):
    """A recent failure (or the provider's Retry-After) says not to call yet; nothing was sent."""

    def __init__(self, message: str):
        super().__init__(message)


class LLMConfigError(ValueError):
    """Settings are missing or unsafe; nothing was sent."""


def _base() -> str:
    base = settings.llm_base_url.rstrip("/")
    if not base.startswith("https://"):
        raise LLMConfigError("LLM_BASE_URL must be an https:// address")
    if not settings.llm_api_key.get_secret_value():
        raise LLMConfigError("LLM_API_KEY is not set")
    if not settings.llm_model:
        raise LLMConfigError("LLM_MODEL is not set")
    return base


def _headers() -> dict:
    return {"Authorization": f"Bearer {settings.llm_api_key.get_secret_value()}"}


async def _spend(operator: bool, tool_finding: bool = False) -> None:
    limit = settings.llm_daily_limit
    if not operator:
        limit -= settings.llm_operator_reserve
        if not tool_finding:  # a busy network log must not use up every analysis
            limit -= settings.llm_tools_reserve
    key = f"edge:llm:calls:{datetime.now(UTC):%Y%m%d}"
    try:
        async with aioredis.from_url(
            settings.redis_url, socket_timeout=2, socket_connect_timeout=2
        ) as client:
            used = await client.incr(key)
            await client.expire(key, 172800)
            if used > limit:
                await client.decr(key)
    except aioredis.RedisError as exc:
        raise LLMBudgetExceeded("External LLM call counter unavailable") from exc
    if used > limit:
        raise LLMBudgetExceeded("Daily external LLM call limit reached")


def _retry_after(response: httpx.Response) -> float | None:
    """Seconds the provider asked us to wait (Retry-After: seconds or HTTP date)."""
    value = (response.headers.get("retry-after") or "").strip()
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            seconds = (parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds()
        except (TypeError, ValueError):
            return None
    return min(max(seconds, COOLDOWN_SECONDS), MAX_PROVIDER_PAUSE_SECONDS)


def _pause_for(exc: httpx.HTTPError) -> float:
    if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 429:
        return _retry_after(exc.response) or COOLDOWN_SECONDS
    return COOLDOWN_SECONDS


async def _failed(exc: httpx.HTTPError) -> None:
    """Pause further calls; give the call back if the provider did no work.

    On 429 the pause follows the provider's Retry-After (a used-up daily quota
    says to wait hours), so the worker stops asking every minute.
    """
    global _cooldown_until
    _cooldown_until = time.monotonic() + _pause_for(exc)
    if isinstance(exc, (httpx.HTTPStatusError, httpx.ConnectError, httpx.ConnectTimeout)):
        try:
            async with aioredis.from_url(
                settings.redis_url, socket_timeout=2, socket_connect_timeout=2
            ) as client:
                await client.decr(f"edge:llm:calls:{datetime.now(UTC):%Y%m%d}")
        except aioredis.RedisError:
            pass  # the call stays counted, which is the safe direction


async def _pace() -> None:
    """Start calls at least llm_min_interval_seconds apart, so a serial worker
    stays under a provider's per-minute limit instead of hitting 429s."""
    global _next_slot
    gap = settings.llm_min_interval_seconds
    if gap <= 0:
        return
    async with _pace_lock:
        now = time.monotonic()
        wait = _next_slot - now
        _next_slot = max(now, _next_slot) + gap
    if wait > 0:
        await asyncio.sleep(wait)


def _check_cooldown() -> None:
    if time.monotonic() < _cooldown_until:
        wait = int(_cooldown_until - time.monotonic())
        raise LLMCoolingDown(f"External LLM failed recently; waiting {wait}s before retry")


def _body(system: str, user: str, **extra) -> dict:
    return {
        "model": settings.llm_model,
        "max_tokens": MAX_OUTPUT_TOKENS,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": redact_text(user)},
        ],
        **extra,
    }


def parse_object(content: str) -> dict:
    """Accept a bare JSON object or one wrapped in a markdown fence."""
    text = re.sub(r"^\s*```(?:json)?\s*|\s*```\s*$", "", content or "")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Model returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise TypeError("Model returned a non-object JSON result")
    return parsed


async def list_models() -> list[str]:
    """The configured model, if the provider currently offers it."""
    global _catalog
    base = _base()
    if time.monotonic() - _catalog[0] > 300 or not _catalog[1]:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(f"{base}/models", headers=_headers())
            response.raise_for_status()
            _catalog = (
                time.monotonic(),
                [m["id"] for m in response.json().get("data", []) if "id" in m],
            )
    return [settings.llm_model] if settings.llm_model in _catalog[1] else []


async def _complete(
    system: str, user: str, timeout: float, operator: bool, tool_finding: bool, **extra
) -> tuple[str, dict]:
    """One counted, paced and redacted call: the reply's text and the response."""
    base = _base()
    _check_cooldown()
    await _pace()
    _check_cooldown()  # a failure while waiting for our slot pauses this call too
    await _spend(operator, tool_finding)
    body = _body(system, user, **extra)
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=10)) as client:
            response = await client.post(
                f"{base}/chat/completions", json=body, headers=_headers()
            )
            response.raise_for_status()
    except httpx.HTTPError as exc:
        await _failed(exc)
        raise
    data = response.json()
    try:
        return data["choices"][0]["message"]["content"], data
    except (KeyError, IndexError, TypeError) as exc:
        raise ValueError("External LLM returned no message") from exc


async def chat_text(system: str, user: str, timeout: float, operator: bool) -> str:
    """A reply in prose. Asked for JSON, the model at times writes good prose anyway."""
    content, _ = await _complete(system, user, timeout, operator, False)
    return content or ""


async def chat_json(
    system: str, user: str, timeout: float, operator: bool, tool_finding: bool = False
) -> dict:
    content, data = await _complete(
        system, user, timeout, operator, tool_finding, response_format={"type": "json_object"}
    )
    parsed = parse_object(content)
    parsed["_edgeguard_runtime"] = {"returned_model": data.get("model"), **metadata()}
    return parsed


async def stream_text(system: str, user: str):
    """Yield report text. Operator requests only."""
    base = _base()
    _check_cooldown()
    await _pace()
    _check_cooldown()
    await _spend(operator=True)
    finished = False
    try:
        async with (
            httpx.AsyncClient(timeout=httpx.Timeout(180, connect=10)) as client,
            client.stream(
                "POST",
                f"{base}/chat/completions",
                json=_body(system, user, stream=True),
                headers=_headers(),
            ) as response,
        ):
            response.raise_for_status()
            async for line in response.aiter_lines():
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    finished = True
                    break
                packet = json.loads(data)
                if packet.get("error"):
                    raise ValueError("External LLM generation failed")
                for choice in packet.get("choices") or []:
                    text = (choice.get("delta") or {}).get("content")
                    if text:
                        yield text
                    reason = choice.get("finish_reason")
                    if reason == "length":
                        raise ValueError(
                            "Report reached output limit; incomplete result was not cached"
                        )
                    finished = finished or bool(reason)
    except httpx.HTTPError as exc:
        await _failed(exc)
        raise
    if not finished:
        raise ValueError("External LLM stream ended before completion")


def metadata() -> dict:
    return {
        "observed_model_digest": None,
        "digest_scope": "External provider; no model digest is available",
        "provider_host": httpx.URL(settings.llm_base_url).host,
        "input_redacted": True,
    }
