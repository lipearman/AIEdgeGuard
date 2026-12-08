# ai-edge-server gateway (consolidated)

ai-edge-server's Traefik + CrowdSec gateway (`aiedge-primary-gateway`) is the only entrance for every app, local and published. Apps that stay on llm-server are reached through a relay on llm-server that only ai-edge-server may use.

| File | Runs on | What it does |
|---|---|---|
| `gw-gen.py` | ai-edge-server | Reads the live gateway config and writes `traefik.yaml.new` / `routes.yaml.new`: entrypoints, routes, relay headers, CrowdSec, baseline rate limits, the throttle forwardAuth |
| `gw-apply.sh` | ai-edge-server | Swaps the config into the read-only config volume, recreates the gateway, runs about 40 route checks and **rolls back on its own** if any check fails |
| `llm-server-relay.yml` | llm-server (`C:\tools\traefik\dynamic\aiedge-relay.yml`) | Relay routes keyed by `X-AIEdge-Entry`, allowed only from ai-edge-server |
| `../throttle/` | ai-edge-server | Per-IP throttle service for the `rate_limit` action, see [docs/rate-limiting.md](../../docs/rate-limiting.md) |

## Change the gateway

The input is the live config, so refresh the backups first. The script is idempotent.

```bash
W=~/aiedge-apps/gw; TS=$(date +%Y%m%d-%H%M%S)
docker exec aiedge-primary-gateway cat /etc/traefik/runtime/traefik.yaml > $W/traefik.yaml.orig-$TS
docker exec aiedge-primary-gateway cat /etc/traefik/runtime/routes.yaml  > $W/routes.yaml.orig-$TS
python3 ~/aiedge-apps/gw-gen.py $W/traefik.yaml.orig-$TS $W/routes.yaml.orig-$TS \
        ~/aiedge-apps/secrets/llm-auth-middlewares.json $W
diff $W/routes.yaml.orig-$TS $W/routes.yaml.new   # review
bash ~/aiedge-apps/gw-apply.sh                     # checks + automatic rollback
```

## Coolify: GitHub webhook route

Coolify on ai-edge-server is tailnet-only (see the next section). One request is public, so that a push to GitHub can start a deployment:

| | |
|---|---|
| Public URL | `POST https://ai-edge-server.tail923b9a.ts.net/webhooks/source/github/events` |
| Router | `aes-coolify-github-webhook` on `funnelroot443`, priority 1000 |
| Target | `http://coolify:8080` (service `aes-coolify`) |
| Protection | rate limit, CrowdSec, then `aes-coolify-github-only` (GitHub's webhook IP ranges). Coolify itself checks the `X-Hub-Signature-256` HMAC |

Everything else on that host name still goes to the relay: a `GET` on the same path and Coolify's `/login` answer 404.

- **GitHub's IP ranges** are the list `GITHUB_HOOK_IPS` in `gw-gen.py`, copied from `hooks` in <https://api.github.com/meta>. If GitHub App deliveries start to fail with 403, refresh the list and apply again.
- **Network:** `gw-apply.sh` connects the gateway to the Docker network `coolify` (with `--gw-priority -1`, like `aiedge-apps`). It does this, and runs the Coolify checks, only when Coolify is installed on the host.
- **Registering a GitHub App in Coolify:** use `https://ai-edge-server.tail923b9a.ts.net:8448` as the custom webhook endpoint, because GitHub sends the browser back to Coolify and that needs the logged-in tailnet session. Afterwards, change the App's **Webhook URL** on GitHub to the public URL above.

## Coolify: UI and apps on the tailnet

The Coolify UI and the apps Coolify runs are reached through the gateway too, so they get the rate limit, CrowdSec IP bans, the throttle and the access log.

| Tailnet URL | `tailscale serve` target | Entrypoint | Router | Target |
|---|---|---|---|---|
| `https://ai-edge-server.tail923b9a.ts.net:8448` | `127.0.0.1:18113` | `tail8448` (`:8102`) | `tail8448-coolify` | `http://coolify:8080` (UI and API) |
| `...:6001` | `127.0.0.1:18114` | `tail6001` (`:8103`) | `tail6001-coolify` | `http://coolify:6001` (realtime websocket) |
| `...:6002` | `127.0.0.1:18115` | `tail6002` (`:8104`) | `tail6002-coolify` | `http://coolify:6002` (terminal websocket) |
| `...:8450` | `127.0.0.1:18116` | `tail8450` (`:8105`) | `tail8450-autodeploy-test` | `http://coolify-autodeploy-test:80` |

- **The websocket ports keep their numbers.** The browser opens `:6001` and `:6002` by number, so only the `tailscale serve` target changes.
- **AppSec is off for the three Coolify routers** (`crowdsec-no-appsec`). The UI posts shell commands, compose files and env files, and the CRS rules score those as attacks. IP reputation and bans still apply. The test app keeps the full WAF.
- **A Coolify app gets a route by its network alias** (General > Network aliases in Coolify), never by a host port mapping: add the alias, deploy, then add a service and a router in `gw-gen.py`.
- **If the gateway is down, the Coolify UI is unreachable.** Coolify itself keeps running. To reach it without the gateway, point the port back at Coolify, and undo it afterwards:

```bash
tailscale serve --bg --https=8448 http://127.0.0.1:8000    # direct
tailscale serve --bg --https=8448 http://127.0.0.1:18113   # back through the gateway
```

## n8n: public webhooks

n8n (Coolify app `n8n`) is reached on port 5678 from the LAN and the tailnet. Its webhooks are public, so that Telegram can deliver bot updates:

| | |
|---|---|
| Public URL | `POST https://ai-edge-server.tail923b9a.ts.net/n8n/webhook/...` (also `/n8n/webhook-test/...`) |
| Router | `aes-n8n-webhook` on `funnelroot443`, priority 1000 |
| Target | `http://n8n:5678` (service `n8n`), with `/n8n` stripped |
| Protection | rate limit, CrowdSec without AppSec, the throttle, then `aes-n8n-telegram-only` (Telegram's webhook IP ranges) |

- **n8n needs `WEBHOOK_URL=https://ai-edge-server.tail923b9a.ts.net/n8n/`** (Coolify > Environment Variables), or it registers `http://localhost:5678` with Telegram and the trigger fails.
- **AppSec is off on this router.** Chat messages are free text; a WAF block makes Telegram retry the same update for hours.
- **Another webhook sender** (not Telegram) gets 403 until its address range is in `TELEGRAM_HOOK_IPS` in `gw-gen.py`.
- The editor and `/rest` are not routed publicly: `/n8n/` and `/n8n/rest/login` answer 404.

## Not in this folder

- **Secrets:** the basic-auth middlewares (`secrets/llm-auth-middlewares.json`), the CrowdSec bouncer key (inside the live `routes.yaml`) and the generated `*.new` / `*.orig-*` files stay on ai-edge-server. Never commit them.
- **A relayed port whose app moved to ai-edge-server:** keep it in `LOCAL_RELAYS` (the gateway still publishes the port) and add it to `LOCAL_MOVED` in `gw-gen.py` with the container's network alias. The router `aes-local<port>` then goes to the container with the same CrowdSec and rate limit; the relay router and its header middleware are dropped. Port 4566 (floci-demo, Coolify service on network `aiedge-apps`) is the first one.
- **Routes added by hand on the live gateway:** paperless (`aes-paperless-entry`, `aes-paperless`, `aes-paperless-gpt` on `funnelroot443`) and n8n (`local5678`, entrypoint `:5678`) are not built by `gw-gen.py`; their rule and service come from the live config. `HAND_ADDED` in `gw-gen.py` gives them CrowdSec, the throttle and the rate limit, so a route cannot stay outside CrowdSec. paperless keeps the full WAF (document uploads pass it). n8n uses `crowdsec-no-appsec`, because its editor posts workflows with code, SQL and shell commands, which the WAF blocks. `gw-apply.sh` checks both, and only where the routers exist. A new hand-added route needs a line in `HAND_ADDED`. The n8n service goes to `http://n8n:5678`, the network alias set in Coolify, and `gw-gen.py` keeps it there: a container name from Coolify carries the deploy time and changes at every deploy.
- **paperless has no host port.** Its Caddy container (Coolify service `paperless-demo`, compose service `gateway`) has the alias `paperless-gateway` on network `aiedge-apps`, and the gateway service `paperless-gateway` goes to `http://paperless-gateway:8080`; `gw-gen.py` keeps it there. Until 2026-12-08 it was published on `0.0.0.0:18201`, a way around the gateway. A Coolify compose service gets its alias the same way: `networks: {aiedge-apps: {aliases: [<name>]}}` on the service, `networks: {aiedge-apps: {external: true}}` at the top level, and no `ports:`.
- **Adding a relayed port:** put it in `LOCAL_RELAYS` in `gw-gen.py` and in `LOCAL_PORTS` in `gw-apply.sh`. Then add a relay router in `llm-server-relay.yml` and a block rule in the llm-server firewall group `AIEdgeGuard lock`.
