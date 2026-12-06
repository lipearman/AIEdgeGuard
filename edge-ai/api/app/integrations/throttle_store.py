"""Per-IP gateway throttles (Defense executor verbs rate_limit / remove_rate_limit).

One Redis key per throttled client, always with a TTL:

    edgeguard:throttle:<ip> = {"rps": 2, "burst": 10, "reason": ..., "set_at": ...}

The gateway's throttle service (edge-guard/throttle) mirrors these keys and
answers Traefik forwardAuth with 429 when that IP goes over its rate. Expiry
is the automatic rollback; deleting the key is the manual one.
"""

import json
import time

import redis.asyncio as aioredis

from app.config import settings

KEY_PREFIX = "edgeguard:throttle:"


def _client():
    return aioredis.from_url(
        settings.redis_url, decode_responses=True, socket_timeout=5, socket_connect_timeout=5
    )


async def set_throttle(ip: str, seconds: int, rps: float, burst: int, reason: str) -> None:
    value = json.dumps(
        {"rps": rps, "burst": burst, "reason": reason[:200], "set_at": int(time.time())}
    )
    async with _client() as client:
        await client.set(KEY_PREFIX + ip, value, ex=int(seconds))


async def remove_throttle(ip: str) -> int:
    async with _client() as client:
        return int(await client.delete(KEY_PREFIX + ip))


async def list_throttles() -> list[dict]:
    out = []
    async with _client() as client:
        async for key in client.scan_iter(match=KEY_PREFIX + "*", count=1000):
            raw, ttl = await client.get(key), await client.ttl(key)
            if raw is None:
                continue
            try:
                spec = json.loads(raw)
            except ValueError:
                spec = {}
            out.append({"ip": key[len(KEY_PREFIX):], "expires_in": ttl, **spec})
    return sorted(out, key=lambda item: item["ip"])
