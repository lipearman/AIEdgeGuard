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

Coolify on ai-edge-server is tailnet-only (`tailscale serve :8448`). One request is public, so that a push to GitHub can start a deployment:

| | |
|---|---|
| Public URL | `POST https://ai-edge-server.tail923b9a.ts.net/webhooks/source/github/events` |
| Router | `aes-coolify-github-webhook` on `funnelroot443`, priority 1000 |
| Target | `http://coolify:8080` (service `aes-coolify`) |
| Protection | rate limit, CrowdSec, then `aes-coolify-github-only` (GitHub's webhook IP ranges). Coolify itself checks the `X-Hub-Signature-256` HMAC |

Everything else on that host name still goes to the relay: a `GET` on the same path and Coolify's `/login` answer 404.

- **GitHub's IP ranges** are the list `GITHUB_HOOK_IPS` in `gw-gen.py`, copied from `hooks` in <https://api.github.com/meta>. If GitHub App deliveries start to fail with 403, refresh the list and apply again.
- **Network:** `gw-apply.sh` connects the gateway to the Docker network `coolify` (with `--gw-priority -1`, like `aiedge-apps`). It does this, and runs the four webhook checks, only when Coolify is installed on the host.
- **Registering a GitHub App in Coolify:** use `https://ai-edge-server.tail923b9a.ts.net:8448` as the custom webhook endpoint, because GitHub sends the browser back to Coolify and that needs the logged-in tailnet session. Afterwards, change the App's **Webhook URL** on GitHub to the public URL above.
- **Other Coolify apps** get no route from this. Each one needs its own router here, or a loopback port mapping plus `tailscale serve`.

## Not in this folder

- **Secrets:** the basic-auth middlewares (`secrets/llm-auth-middlewares.json`), the CrowdSec bouncer key (inside the live `routes.yaml`) and the generated `*.new` / `*.orig-*` files stay on ai-edge-server. Never commit them.
- **Adding a relayed port:** put it in `LOCAL_RELAYS` in `gw-gen.py` and in `LOCAL_PORTS` in `gw-apply.sh`. Then add a relay router in `llm-server-relay.yml` and a block rule in the llm-server firewall group `AIEdgeGuard lock`.
