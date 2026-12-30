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
- **A 403 can also come from the WAF.** The CRS rules take some commit messages and file names for attacks. `crowdsec/appsec-rules/github-webhook-exclusion.yaml` skips the rules that misfired, for those two fields on this path only. To check a new case, run `cscli alerts list` in the CrowdSec container and look for a GitHub address, then `cscli alerts inspect <id> -d` for the rule number. On the server the file is copied into the CrowdSec config volume (`/etc/crowdsec/appsec-rules/`), so copy it again if that volume is recreated.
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

## Access log

`../scanners/housekeeping.sh` checks the gateway's `access.log` every minute. Over 100 MB it renames the file, sends Traefik `USR1` to open a new one, and keeps the 5 newest old files compressed. CrowdSec reopens the file by itself. The API polls every 3 seconds, so its request history can miss up to about 3 seconds at a rotation.

## CrowdSec: how the gateway learns who is banned

Stream mode: the gateway fetches the changes to the ban list every 10 seconds and answers from its own memory. The 56 routers share one list and one fetch.

| Tested on a throwaway gateway with 15,000 bans, 2026-12-29 | Live mode (before) | Stream mode |
|---|---|---|
| 300 requests from 300 new addresses | 6.4 s | 0.3 s |
| New ban or unban takes effect | next check, or up to 10 s | up to 10 s |
| CrowdSec unreachable | 403 to new addresses | 403 to everyone after up to about 12 s |
| CrowdSec back | at once | up to about 11 s, earlier bans still in force |

- One failed fetch is enough for the 403, so a CrowdSec reload can answer 403 for up to about 10 seconds longer than the reload itself.
- `updateMaxFailure` must stay at 0 with plugin 1.3.5: with a higher value, a gateway that starts before CrowdSec would not load the existing bans.
- The WAF (AppSec) is still asked for every request.

## CrowdSec: how long an attacker is blocked

[`../crowdsec/profiles.yaml`](../crowdsec/profiles.yaml) is a copy of the live file, which sits in the CrowdSec config volume. Changing it here changes nothing on the server until it is applied.

| Case | Block |
|---|---|
| First attack, whatever number of rules it sets off | 30 minutes |
| The address comes back after an earlier block has ended | 24 hours |

- History goes back 7 days (`db_config.flush.max_age`).
- A block lifted by hand counts as an ended one. For a false alarm, allowlist the address too, or its next alert blocks it for 24 hours.
- Blocks approved in EdgeGuard keep the approved time.

The office's public IP is exempt from automatic blocks: [`../crowdsec/office-ip-whitelist.yaml`](../crowdsec/office-ip-whitelist.yaml), live as `/etc/crowdsec/parsers/s02-enrich/edgeguard-office.yaml`. The WAF still refuses its malicious requests. When the ISP changes the address, `update_check.py` names what to edit: this file, `protected_ranges` in `policy.yaml`, or both.

To apply a change (shown for `profiles.yaml`), copy the file to the server and run this there. The reload makes the gateway answer 403 to everyone for about 6 seconds.

```bash
C=aiedge-gateway-crowdsec-1
docker exec $C cat /etc/crowdsec/profiles.yaml > ~/aiedge-security/crowdsec-profiles.bak.yaml
docker exec -i $C sh -c 'cat > /etc/crowdsec/profiles.yaml' < profiles.yaml
docker exec $C crowdsec -t && docker exec $C kill -HUP 1   # reload only if the check passes
```

Never reload with `docker kill -s HUP`: Docker then treats the container as stopped by hand and does not start it after a server restart, and without CrowdSec the gateway answers 403 to everyone. This happened on 2026-12-29. If it was used, `docker restart` the container.

If the check fails, write the backup back the same way.

## Not in this folder

- **Secrets:** the basic-auth middlewares (`secrets/llm-auth-middlewares.json`), the CrowdSec bouncer key (inside the live `routes.yaml`) and the generated `*.new` / `*.orig-*` files stay on ai-edge-server. Never commit them.
- **A relayed port whose app moved to ai-edge-server:** keep it in `LOCAL_RELAYS` (the gateway still publishes the port) and add it to `LOCAL_MOVED` in `gw-gen.py` with the container's network alias. The router `aes-local<port>` then goes to the container with the same CrowdSec and rate limit; the relay router and its header middleware are dropped. Port 4566 (floci-demo, Coolify service on network `aiedge-apps`) is the first one.
- **Routes added by hand on the live gateway:** n8n (`local5678`, entrypoint `:5678`) is not built by `gw-gen.py`; its rule and service come from the live config. `HAND_ADDED` in `gw-gen.py` gives it CrowdSec, the throttle and the rate limit, so a route cannot stay outside CrowdSec. n8n uses `crowdsec-no-appsec`, because its editor posts workflows with code, SQL and shell commands, which the WAF blocks. `gw-apply.sh` checks it only where its router exists. A new hand-added route needs a line in `HAND_ADDED`. The n8n service goes to `http://n8n:5678`, the network alias set in Coolify, and `gw-gen.py` keeps it there: a container name from Coolify carries the deploy time and changes at every deploy.
- **paperless was removed on 2026-12-23** (Coolify service `paperless-demo`, its volumes and its routes `/paperless/` and `/paperless-gpt/`). A backup of its documents and database stays in `~/backups/paperless/` on the server.
- **Adding a relayed port:** put it in `LOCAL_RELAYS` in `gw-gen.py` and in `LOCAL_PORTS` in `gw-apply.sh`. Then add a relay router in `llm-server-relay.yml` and a block rule in the llm-server firewall group `AIEdgeGuard lock`.
