"""Per-IP throttle check for the AIEdgeGuard gateway (Traefik forwardAuth).

The Defense executor's `rate_limit` action writes one Redis key per client:

    edgeguard:throttle:<ip> = {"rps": 2, "burst": 10, ...}   (always with EX = TTL)

This service mirrors those keys into memory every REFRESH_SECONDS and answers
the forwardAuth sub-request Traefik makes for each gateway request:

    200  client is not throttled, or is inside its token bucket
    429  throttled client is over its rate (Retry-After is set)

Safety properties:
  * The request path never waits on Redis. If Redis is unreachable the last
    known throttles stay until their own deadline; nothing new is learnt.
  * A key without a TTL is ignored: every throttle must expire by itself.
  * Deleting the key (remove_rate_limit) lifts the throttle within one refresh.
  * The client IP comes from X-Forwarded-For, walking right to left past the
    gateway's own proxies (TRUSTED_PROXIES), so a client cannot pick its own
    IP by sending the header: the gateway strips it on untrusted entrypoints
    and Tailscale appends the real peer on the trusted ones.
  * The gateway reaches this service through a failover service whose
    fallback answers 200, so if this container is down nothing is throttled
    (fail open) instead of every route failing.

Standard library only (tiny RESP client below), so the image builds offline.
"""

import ipaddress
import json
import math
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY_PREFIX = "edgeguard:throttle:"
MAX_RPS = 1000.0
MAX_BURST = 10000
DEBUG = os.environ.get("THROTTLE_DEBUG", "") == "1"


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def parse_trusted(value: str) -> list:
    nets = []
    for part in value.split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def normalize_ip(value: str) -> str:
    """Canonical text form of an IP (IPv4-mapped IPv6 becomes IPv4), else ''."""
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return ""
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped or addr)


def client_ip(xff: str, trusted: list) -> str:
    """Rightmost X-Forwarded-For entry that is not one of our own proxies."""
    for part in reversed((xff or "").split(",")):
        ip = normalize_ip(part)
        if not ip:
            continue
        addr = ipaddress.ip_address(ip)
        if any(addr in net for net in trusted):
            continue
        return ip
    return ""


class RedisError(Exception):
    pass


class MiniRedis:
    """Just enough RESP2 for SCAN / GET / PTTL."""

    def __init__(self, host: str, port: int, db: int, timeout: float = 2.0):
        self.addr, self.db, self.timeout = (host, port), db, timeout
        self.sock = None
        self.reader = None

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = self.reader = None

    def _connect(self) -> None:
        self.sock = socket.create_connection(self.addr, timeout=self.timeout)
        self.reader = self.sock.makefile("rb")
        if self.db:
            self._send("SELECT", str(self.db))
            self._read()

    def _send(self, *args) -> None:
        out = [b"*%d\r\n" % len(args)]
        for arg in args:
            data = arg if isinstance(arg, bytes) else str(arg).encode()
            out.append(b"$%d\r\n%s\r\n" % (len(data), data))
        self.sock.sendall(b"".join(out))

    def _read(self):
        line = self.reader.readline()
        if not line.endswith(b"\r\n"):
            raise RedisError("connection closed")
        kind, rest = line[:1], line[1:-2]
        if kind == b"+":
            return rest
        if kind == b"-":
            raise RedisError(rest.decode(errors="replace"))
        if kind == b":":
            return int(rest)
        if kind == b"$":
            size = int(rest)
            if size < 0:
                return None
            data = self.reader.read(size + 2)
            if len(data) != size + 2:
                raise RedisError("short read")
            return data[:-2]
        if kind == b"*":
            size = int(rest)
            return None if size < 0 else [self._read() for _ in range(size)]
        raise RedisError(f"bad reply {line[:20]!r}")

    def cmd(self, *args):
        try:
            if self.sock is None:
                self._connect()
            self._send(*args)
            return self._read()
        except (OSError, ValueError, RedisError):
            self.close()
            raise


def read_throttles(redis, now: float) -> dict:
    """{ip: (rps, burst, deadline_monotonic)} for every valid key in Redis."""
    keys, cursor = [], b"0"
    while True:
        cursor, batch = redis.cmd("SCAN", cursor, "MATCH", KEY_PREFIX + "*", "COUNT", "1000")
        keys.extend(batch or [])
        if cursor in (b"0", 0, "0"):
            break
    found = {}
    for key in keys:
        name = key.decode(errors="replace") if isinstance(key, bytes) else str(key)
        ip = normalize_ip(name[len(KEY_PREFIX):])
        raw = redis.cmd("GET", key)
        ttl_ms = redis.cmd("PTTL", key)
        if not ip or raw is None or not isinstance(ttl_ms, int) or ttl_ms <= 0:
            continue  # bad name, gone, or no TTL (-1): never throttle forever
        try:
            spec = json.loads(raw)
            rps = float(spec.get("rps"))
            burst = int(spec.get("burst"))
        except (ValueError, TypeError, AttributeError):
            continue
        if not math.isfinite(rps) or rps <= 0 or burst < 1:
            continue
        found[ip] = (min(rps, MAX_RPS), min(burst, MAX_BURST), now + ttl_ms / 1000.0)
    return found


class Throttles:
    """In-memory mirror of the Redis throttles plus one token bucket per IP."""

    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}  # ip -> dict(rps, burst, deadline, tokens, last)
        self.redis_ok = False
        self.last_refresh = 0.0

    def replace(self, found: dict, now: float) -> None:
        with self.lock:
            fresh = {}
            for ip, (rps, burst, deadline) in found.items():
                old = self.entries.get(ip)
                if old and old["rps"] == rps and old["burst"] == burst:
                    old["deadline"] = deadline
                    fresh[ip] = old
                else:
                    fresh[ip] = {"rps": rps, "burst": burst, "deadline": deadline,
                                 "tokens": float(burst), "last": now}
            self.entries = fresh
            self.redis_ok = True
            self.last_refresh = now

    def check(self, ip: str, now: float):
        """(allowed, retry_after_seconds)."""
        if not ip:
            return True, 0
        with self.lock:
            entry = self.entries.get(ip)
            if entry is None:
                return True, 0
            if now >= entry["deadline"]:
                del self.entries[ip]
                return True, 0
            entry["tokens"] = min(
                float(entry["burst"]), entry["tokens"] + (now - entry["last"]) * entry["rps"]
            )
            entry["last"] = now
            if entry["tokens"] >= 1.0:
                entry["tokens"] -= 1.0
                return True, 0
            return False, max(1, math.ceil((1.0 - entry["tokens"]) / entry["rps"]))

    def snapshot(self, now: float) -> list:
        with self.lock:
            return [
                {"ip": ip, "rps": e["rps"], "burst": e["burst"],
                 "expires_in": max(0, round(e["deadline"] - now))}
                for ip, e in sorted(self.entries.items()) if e["deadline"] > now
            ]


class DenyLog:
    """Summarise 429s: one stderr line per IP per window, not one per request."""

    def __init__(self, window: float = 10.0):
        self.window, self.lock, self.counts, self.started = window, threading.Lock(), {}, time.monotonic()

    def add(self, ip: str) -> None:
        with self.lock:
            self.counts[ip] = self.counts.get(ip, 0) + 1

    def flush(self, now: float) -> None:
        with self.lock:
            if now - self.started < self.window or not self.counts:
                return
            counts, self.counts, self.started = self.counts, {}, now
        for ip, n in sorted(counts.items()):
            sys.stderr.write(f"[throttle] 429 x{n} for {ip}\n")


def refresher(state: Throttles, redis, interval: float, denials: DenyLog) -> None:
    failing = False
    while True:
        now = time.monotonic()
        try:
            state.replace(read_throttles(redis, now), now)
            if failing:
                sys.stderr.write("[throttle] redis reachable again\n")
            failing = False
        except Exception as exc:  # noqa: BLE001 - keep serving, fail open
            state.redis_ok = False
            if not failing:
                sys.stderr.write(f"[throttle] redis refresh failed, keeping last known list: {exc}\n")
            failing = True
        denials.flush(now)
        time.sleep(interval)


def make_handler(state: Throttles, trusted: list, denials: DenyLog):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "aiedge-throttle"
        sys_version = ""

        def _reply(self, code: int, body: bytes, extra: dict | None = None,
                   ctype: str = "text/plain; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _handle(self) -> None:
            now = time.monotonic()
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                body = json.dumps({"ok": True, "redis": state.redis_ok,
                                   "throttled": len(state.snapshot(now))}).encode()
                return self._reply(200, body, ctype="application/json")
            if path == "/status":
                return self._reply(200, json.dumps(state.snapshot(now)).encode(),
                                   ctype="application/json")
            ip = client_ip(self.headers.get("X-Forwarded-For", ""), trusted)
            allowed, retry = state.check(ip, now)
            if DEBUG:
                sys.stderr.write(f"[throttle] check xff={self.headers.get('X-Forwarded-For')!r} "
                                 f"ip={ip!r} allowed={allowed}\n")
            if allowed:
                return self._reply(200, b"")
            denials.add(ip)
            return self._reply(
                429, b"Too Many Requests (AIEdgeGuard rate limit)\n",
                {"Retry-After": str(retry), "X-EdgeGuard-Throttle": "rate_limit"},
            )

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _handle

        def log_message(self, *args) -> None:  # access is in the gateway log
            pass

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:
        # Traefik health checks and keep-alive pools close idle sockets; that
        # is normal and must not fill the log with tracebacks.
        if isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def main() -> None:
    trusted = parse_trusted(os.environ.get("TRUSTED_PROXIES", "127.0.0.1/32,::1/128,172.30.42.1/32"))
    redis = MiniRedis(os.environ.get("REDIS_HOST", "redis"), int(os.environ.get("REDIS_PORT", "6379")),
                      int(os.environ.get("REDIS_DB", "0")))
    state, denials = Throttles(), DenyLog()
    threading.Thread(target=refresher, args=(state, redis, _env_float("REFRESH_SECONDS", 2.0), denials),
                     daemon=True).start()
    server = Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))),
                    make_handler(state, trusted, denials))
    sys.stderr.write(f"[throttle] listening on {server.server_address}, trusted proxies {trusted}\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
