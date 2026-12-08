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

## Not in this folder

- **Secrets:** the basic-auth middlewares (`secrets/llm-auth-middlewares.json`), the CrowdSec bouncer key (inside the live `routes.yaml`) and the generated `*.new` / `*.orig-*` files stay on ai-edge-server. Never commit them.
- **Adding a relayed port:** put it in `LOCAL_RELAYS` in `gw-gen.py` and in `LOCAL_PORTS` in `gw-apply.sh`. Then add a relay router in `llm-server-relay.yml` and a block rule in the llm-server firewall group `AIEdgeGuard lock`.
