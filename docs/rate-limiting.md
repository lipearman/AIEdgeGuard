# Rate limiting

Rate limiting has two layers. The baseline protects every public route all the time. The `rate_limit` action adds a much tighter, time-bound limit for one suspicious source when the Policy Engine approves it.

## 1. Gateway baseline

The gateway generator adds a Traefik `rateLimit` middleware, keyed on the client IP, to every public HTTP router. It runs **before** CrowdSec, so a flood is rejected in memory and never reaches LAPI or AppSec.

| Routers | Limit per client IP | How the client IP is found |
|---|---|---|
| Funnel / `tailscale serve` entrypoints | 20 req/s, burst 100 | rightmost `X-Forwarded-For` entry (`ipStrategy.depth: 1`), written by Tailscale |
| Local ports (`:8080`, relayed app ports, Attack Lab pilot) | 20 req/s, burst 100 | TCP peer address; Traefik strips client-sent `X-Forwarded-For` on these untrusted entrypoints |
| CrowdSec UI login (both entrypoints) | 1 req/s, burst 60, plus CrowdSec IP bans | as above, one router per entrypoint |
| Binary upload APIs (S3, image, audio) | 200 req/s, burst 400 | TCP peer address |

An IPv6 `/64` counts as one client (`ipv6Subnet: 64`), because one customer owns the whole range and could otherwise use a new address for every request. IPv4 counts per address. The `rate_limit` action below and CrowdSec bans still apply to single IPv6 addresses.

### Open requests

A rate limit does not see slow requests or websockets that stay open. Two `inFlightReq` limits follow it, still before CrowdSec:

| Routers | Per client | Per router, all clients together |
|---|---|---|
| Funnel and `:8080` | 100 | 300 |
| Tailnet-only ports, n8n `:5678`, floci `:4566` | 300 | 600 |

- Measured 2026-12-06 to 2026-12-29: a real public client had at most 58 requests open, the Coolify UI on the tailnet 231.
- The router limit keeps a flood from many addresses inside one app: that app answers 429 to new visitors, the others keep working.
- Tested on a throwaway gateway with these middlewares: 500 slow requests from 500 addresses gave 300 answers and 200 times 429, and another app answered normally meanwhile.

Private login entrypoints are left out: the client IP is not visible there, so one bucket would cover every user. Over the limit, the gateway answers `429 Too Many Requests` and the access log records it, so the traffic collector sees it as evidence.

## 2. Per-IP `rate_limit` action

```
Analysis Agent proposes rate_limit
  -> Policy Engine (same gates as temporary_ip_block)
  -> Defense executor: Redis key edgeguard:throttle:<ip>, EX = duration
  -> aiedge-throttle mirrors the keys every 2 s
  -> gateway forwardAuth on each public request -> 200 or 429 (Retry-After)
```

- **Verb:** `rate_limit` is in the policy allowlist next to `temporary_ip_block`. The Policy Engine treats it like a block:
  - the target must be the observed source IP;
  - protected ranges (RFC1918, Tailscale CGNAT, loopback) always need human approval;
  - attack type, confidence and severity floors apply;
  - the duration is clamped to `max_duration_seconds`;
  - the cooldown counts earlier enforcements of the *same* action.
- **Parameters** are owned by the policy (`policy.yaml` → `rate_limit`): 2 req/s, burst 10 by default.
- **Choosing the action:** the analysis prompt (`analysis-v3-ratelimit-20261207`) asks the model to propose `rate_limit` for volume-driven behaviour without an exploit payload, such as brute force, scanning or floods. It keeps `temporary_ip_block` for concrete exploit attempts.
- **Why not CrowdSec:** throttles are not stored as CrowdSec decisions because the Traefik bouncer plugin turns unknown decision types into a block.

### TTL and rollback

- **Automatic:** every throttle is a Redis key with a TTL equal to the decision's duration (at most 24 h in the executor; the policy clamps further). The throttle service ignores a key without a TTL, so no throttle can be permanent.
- **Manual:** `remove_rate_limit` deletes the key, and the throttle lifts within one refresh (about 2 s):

  ```
  docker exec <api> python -m app.throttle_cli list
  docker exec <api> python -m app.throttle_cli remove 203.0.113.9
  ```

### Failure behaviour

- **Redis unreachable:** the throttle service keeps the last known throttles until their own deadline and learns no new ones.
- **Throttle container down:** the gateway reaches it through a Traefik `failover` service whose fallback is `ping@internal` (200), so nothing is throttled; the gateway does not fail every route. A health check (2 s interval) drives the switch: in testing, one request returned 502 in the moment before the switch.
- **Client IP spoofing:** the client IP is the rightmost `X-Forwarded-For` entry that is not one of the gateway's own proxies. A client cannot choose it by sending the header: on Funnel, Tailscale appends the real peer; on local ports, Traefik removes the header.

### Code

| Part | File |
|---|---|
| Throttle service (stdlib only) | `edge-guard/throttle/throttle.py`, `Dockerfile`, `compose.yaml` |
| Executor verbs | `edge-ai/api/app/agents/defense.py` |
| Redis store | `edge-ai/api/app/integrations/throttle_store.py` |
| Policy | `edge-ai/api/app/policy.yaml` |
| Operator CLI | `edge-ai/api/app/throttle_cli.py` |
| Tests | `edge-ai/api/tests/test_rate_limit.py` |

### Dashboard

The **Containment** tab lists active throttles (IP, limit, time left, reason). **Remove** (responder role) deletes one and records a `remove_rate_limit` decision with the operator's name. See [Containment](containment.md).

## Baseline measurement (2026-12-07)

Data: 7,854 requests from the ai-edge-server gateway access log over 24 h (2026-12-06 03:17 to 2026-12-07 03:12 UTC). Client = rightmost `X-Forwarded-For` entry, else the TCP peer.

| Client kind | Busiest 1 s | Busiest 10 s (average) |
|---|---|---|
| Real browsers and relays (Tailscale, public IPv6, llm-server relay) | 38 requests (a full dashboard load) | 56 requests (5.6 req/s) |
| Rate-limit load tests run on 2026-12-07 | 626–716 requests | 1,000 requests (100 req/s), all over the limit got 429 |

All 1,412 responses with status 429 came from those load tests or from the lab throttle test; no real client was limited.

**Earlier decision (replaced on 2026-12-13):** Decision: keep 50 req/s, burst 200. That is about 5× the busiest real second, and about 9× the busiest real 10 s. Some sources carry many users: the llm-server relay (`100.99.80.84`) and the Docker bridge (`172.30.42.1`) are each one bucket. So a tighter baseline would throttle groups of people, not single clients. Measure again when there is a week of real traffic; per-IP abuse is handled by the `rate_limit` action, not by lowering the baseline.

### Second measurement, 6-13 Dec 2026: 20 req/s, burst 100

The access log now holds a week (27,504 requests, 18,537 left after removing curl, Python and the labs). Replayed through one token bucket per router and client IP:

| Average / burst | Normal requests rejected | Test requests rejected | Fewest tokens left in normal use |
|---|---|---|---|
| 50 / 200 | 0 | 1,398 | 172 |
| **20 / 100** | 0 | 2,258 | 70 |
| 10 / 60 | 0 | 2,990 | 25 |
| 10 / 40 | 0 | 3,201 | 5 |

The llm-server relay, which carried many users in one bucket, is gone. Offices behind one public IP still share a bucket: raise the burst if they report 429. This limit stops floods, not slow enumeration (the December pentest averaged about 14 req/s).

## What is still open

- **Auto-execution is still off** (`DEFENSE_AUTO_EXECUTE=false`). Approved `rate_limit` proposals wait for an operator, like blocks.
- **Measurement:** one week, few users (above). Re-measure when more people use the apps.
