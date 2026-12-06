# Rate limiting

Rate limiting has two layers. The baseline protects every public route all the time. The `rate_limit` action adds a much tighter, time-bound limit for one suspicious source when the Policy Engine approves it.

## 1. Gateway baseline

The gateway generator adds a Traefik `rateLimit` middleware, keyed on the client IP, to every public HTTP router. It runs **before** CrowdSec, so a flood is rejected in memory and never reaches LAPI or AppSec.

| Routers | Limit per client IP | How the client IP is found |
|---|---|---|
| Funnel / `tailscale serve` entrypoints | 50 req/s, burst 200 | rightmost `X-Forwarded-For` entry (`ipStrategy.depth: 1`), written by Tailscale |
| Local ports (`:8080`, relayed app ports, Attack Lab pilot) | 50 req/s, burst 200 | TCP peer address; Traefik strips client-sent `X-Forwarded-For` on these untrusted entrypoints |
| Binary upload APIs (S3, image, audio) | 200 req/s, burst 400 | TCP peer address |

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

## What is still open

- **Auto-execution is still off** (`DEFENSE_AUTO_EXECUTE=false`). Approved `rate_limit` proposals wait for an operator, like blocks.
- **Rollback has no dashboard button:** it uses the TTL or the CLI above.
- **Measurement:** the baseline numbers are a first setting. Tune them against measured traffic: an office behind one NAT shares one bucket.
- **Roles and MFA** for approvers (Release 4, item 2) are not done.
