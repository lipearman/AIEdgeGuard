#!/usr/bin/env bash
# Install the consolidated gateway on ai-edge-server (runs as edgeadmin, docker group).
# Expects ~/aiedge-apps/gw/{traefik,routes}.yaml.new from gw-gen.py and the
# matching *.orig-* backups. Rolls back to the old container + config on failure.
set -uo pipefail
W=~/aiedge-apps/gw
GW=aiedge-primary-gateway
H=ai-edge-server.tail923b9a.ts.net
LOG=~/aiedge-gw-apply-$(date +%Y%m%d-%H%M%S).log
exec > >(tee -a "$LOG") 2>&1
ORIG_T=$(ls -t $W/traefik.yaml.orig-* | head -1)
ORIG_R=$(ls -t $W/routes.yaml.orig-* | head -1)
IMAGE=$(docker inspect $GW -f '{{.Config.Image}}')
# Ports served on all interfaces (like :8080). 2026-12-10: the llm-server relays
# are gone, so only the apps that really run here stay published. Keep in sync
# with LOCAL_RELAYS / DEAD_PORTS in gw-gen.py.
LOCAL_PORTS="5678 4566"
PUB=""; for p in $LOCAL_PORTS; do PUB="$PUB -p $p:$p"; done
echo "== $(date -Is) apply; image=$IMAGE backups=$ORIG_T $ORIG_R"

echo "== images + labs"
docker image inspect bkimminich/juice-shop:latest >/dev/null 2>&1 || \
  gunzip -c ~/aiedge-apps/images/aiedge-apps-images.tar.gz | docker load
# A service in compose.yaml that moved to Coolify carries a profile, so "up" skips it. The
# Attack Lab is the Coolify service attack-lab since 2026-12-08 and must not start here again.
if [ -n "$(docker compose -f ~/aiedge-apps/compose.yaml config --services 2>/dev/null)" ]; then
  docker compose -f ~/aiedge-apps/compose.yaml up -d || { echo "ERROR labs up failed"; exit 1; }
else
  echo "compose.yaml has nothing left to start (the labs run under Coolify)"
fi

# The config volume is mounted read-only in the gateway: write it via a helper.
put() { # traefik-file routes-file (both inside $W)
  docker run --rm --entrypoint sh -v aiedge-primary-gateway-config:/c -v "$W":/src:ro "$IMAGE" \
    -c "cat /src/$(basename "$1") > /c/runtime/traefik.yaml && cat /src/$(basename "$2") > /c/runtime/routes.yaml"
}
rollback() {
  echo "!! ROLLBACK: $1"
  docker rm -f $GW >/dev/null 2>&1
  docker rename $GW-old $GW
  put "$ORIG_T" "$ORIG_R" && echo "original config restored"
  docker start $GW >/dev/null && echo "old gateway restored"
  exit 1
}

echo "== swap config + recreate $GW"
docker stop $GW >/dev/null && docker rename $GW $GW-old
put $W/traefik.yaml.new $W/routes.yaml.new || rollback "config write failed"
docker run -d --name $GW --restart unless-stopped \
  --label com.aiedge.deployment=gateway-20261206-consolidated \
  -v aiedge-gateway_plugins_storage:/plugins-storage \
  -v aiedge-primary-gateway-config:/etc/traefik:ro \
  -v aiedge-gateway-traefik-logs:/var/log/traefik \
  --network aiedge-gateway_ingress \
  -p 127.0.0.1:18104:8092 -p 127.0.0.1:18105:8093 -p 127.0.0.1:18106:8094 \
  -p 127.0.0.1:18101:8091 -p 127.0.0.1:18107:8095 -p 127.0.0.1:18108:8096 -p 127.0.0.1:18109:8097 -p 127.0.0.1:18110:8098 -p 127.0.0.1:18111:8099 -p 127.0.0.1:18112:8101   -p 127.0.0.1:18113:8102 -p 127.0.0.1:18114:8103 -p 127.0.0.1:18115:8104 -p 127.0.0.1:18116:8105 \
  -p 8080:8080 $PUB \
  "$IMAGE" --configFile=/etc/traefik/runtime/traefik.yaml >/dev/null || rollback "docker run failed"
docker network connect aiedge-stage_stage $GW || rollback "net stage"
# -1: published ports must keep using the ingress network, or CrowdSec sees
# every visitor as the aiedge-apps bridge gateway instead of the real IP.
docker network connect --gw-priority -1 aiedge-apps $GW || rollback "net apps"
# Coolify (when installed on this host): the gateway joins its network to reach
# Coolify itself (UI, realtime, terminal, GitHub webhook) and the apps Coolify
# runs, by their network aliases (see gw-gen.py).
HAS_COOLIFY=""
if docker network inspect coolify >/dev/null 2>&1 && docker inspect coolify >/dev/null 2>&1; then
  HAS_COOLIFY=1
  docker network connect --gw-priority -1 coolify $GW || rollback "net coolify"
fi

code() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$@"; }
expect() { # name, allowed-codes-regex, curl args...
  local name=$1 want=$2; shift 2; local got; got=$(code "$@")
  printf '%-44s %s (want %s)\n' "$name" "$got" "$want"
  [[ $got =~ ^($want)$ ]] || FAIL="$FAIL $name"
}
for i in $(seq 1 30); do [ "$(code -H "Host: $H" http://127.0.0.1:18104/AIEdgeGuard/health)" = 200 ] && break; sleep 2; done

FAIL=""
expect "443 /AIEdgeGuard/health"            '200'     -H "Host: $H" http://127.0.0.1:18104/AIEdgeGuard/health
# relays retired 2026-12-10: unknown paths must 404 at once (no catch-all left)
expect "443 unknown path -> 404 (no catch-all)" '404' -H "Host: $H" http://127.0.0.1:18104/gw-apply-no-such-path
# The dashboard at / is open to everyone, but only tailnet visitors get the full data. The
# X-Forwarded-For stands in for the visitor. dash VIEW NAME curl-args: what the data must be.
dash() {
  local want=$1 name=$2; shift 2; local body got=error
  body=$(curl -s --max-time 20 "$@" http://127.0.0.1:18104/_dash/data/status.json)
  case $body in *'"containers"'*|*'"kernel"'*) got=full;; '{"ts"'*) got=public;; esac
  printf '%-44s %s (want %s)\n' "$name" "$got" "$want"
  [ "$got" = "$want" ] || FAIL="$FAIL $name"
}
expect "443 / dashboard, tailnet IP (Coolify)" '200'  -H "Host: $H" -H "X-Forwarded-For: 100.100.10.10" http://127.0.0.1:18104/
expect "443 / dashboard, other IP"          '200'     -H "Host: $H" -H "X-Forwarded-For: 203.0.113.9" http://127.0.0.1:18104/
expect "443 / dashboard POST -> 404"        '404'     -X POST -H "Host: $H" -H "X-Forwarded-For: 203.0.113.9" http://127.0.0.1:18104/
expect "443 /_dash/apps.json, other IP -> 404" '404'  -H "Host: $H" -H "X-Forwarded-For: 203.0.113.9" -H "X-Dash-View: full" http://127.0.0.1:18104/_dash/apps.json
dash full   "443 dashboard data, tailnet IP"          -H "Host: $H" -H "X-Forwarded-For: 100.100.10.10"
dash public "443 dashboard data, other IP"            -H "Host: $H" -H "X-Forwarded-For: 203.0.113.9"
dash public "443 dashboard data, forged header"       -H "Host: $H" -H "X-Forwarded-For: 203.0.113.9" -H "X-Dash-View: full"
dash public "443 dashboard data, Funnel"              -H "Host: $H" -H "X-Forwarded-For: 100.100.10.10" -H "Tailscale-Funnel-Request: ?1" -H "X-Dash-View: full"
expect "443 /claimplus.html -> 404"         '404'     -H "Host: $H" http://127.0.0.1:18104/claimplus.html
expect "443 /AiTradingHunter/ is off"       '404'   -H "Host: $H" http://127.0.0.1:18104/AiTradingHunter/
expect "8080 /AiTradingHunter/ is off"      '404'   -H "Host: 100.69.7.7" http://127.0.0.1:8080/AiTradingHunter/
expect "443 /suno/api/health -> 404"        '404'     -H "Host: $H" http://127.0.0.1:18104/suno/api/health
expect "443 /labs/juice/ is off"          '404'     -H "Host: $H" http://127.0.0.1:18104/labs/juice/
expect "443 /labs/dvwa/ is off"          '404'     -H "Host: $H" http://127.0.0.1:18104/labs/dvwa/
expect "10000 / -> 404 (no catch-all)"      '404'     -H "Host: $H" http://127.0.0.1:18101/
expect "10000 /forgemind/ -> 404"           '404'     -H "Host: $H" http://127.0.0.1:18101/forgemind/
expect "10000 ERPNext /api/method/ping"     '200'     -H "Host: $H" http://127.0.0.1:18101/api/method/ping
expect "10000 ERPNext /login"               '200'     -H "Host: $H" http://127.0.0.1:18101/login
expect "10000 ERPNext /erpnext -> /desk"    '30[1278]' -H "Host: $H" http://127.0.0.1:18101/erpnext
expect "8443 /AIEdgeGuard/health"           '200'     -H "Host: $H" http://127.0.0.1:18107/AIEdgeGuard/health
expect "8443 /aiedge/ needs auth"           '401'     -H "Host: $H" http://127.0.0.1:18107/aiedge/health
expect "8443 /demo/ -> 404"                 '404'     -H "Host: $H" http://127.0.0.1:18107/demo/
expect "8445 private needs login"           '401'     -H "Host: $H" http://127.0.0.1:18105/AIEdgeGuard/
expect "8080 short host -> 404"             '404'     -H "Host: ai-edge-server" http://127.0.0.1:8080/
# agents-office moved from llm-server to Coolify on 2026-12-08: it is under /agentsoffice/ now.
expect "8080 /agentsoffice/ (local, Coolify)"   '200|30[1278]' -H "Host: 100.69.7.7" http://127.0.0.1:8080/agentsoffice/
expect "8080 /MetaTreader/ (relay)"         '200|401' -H "Host: 100.69.7.7" http://127.0.0.1:8080/MetaTreader/
expect "8447 / -> 404"                     '404'     -H "Host: $H" http://127.0.0.1:18109/
expect "14000 helpdesk"                     '200'     -H "Host: ai-edge-server:14000" http://127.0.0.1:18110/api/health
expect "443 /claimplus/api/health (local app)" '200'   -H "Host: $H" http://127.0.0.1:18104/claimplus/api/health
expect "443 /claimplus -> /claimplus/docs"  '30[1278]' -H "Host: $H" http://127.0.0.1:18104/claimplus
expect "443 /sarentour/health (local app)"  '200'     -H "Host: $H" http://127.0.0.1:18104/sarentour/health
expect "443 /botpress/desk (local, Coolify)" '200'   -H "Host: $H" http://127.0.0.1:18104/botpress/desk
expect "443 /botpress/api needs login"     '401'   -H "Host: $H" http://127.0.0.1:18104/botpress/api/bootstrap
expect "443 /phonelink/health (Coolify)"    '200'     -H "Host: $H" http://127.0.0.1:18104/phonelink/health
expect "443 /phonelink/api needs login"     '401'     -H "Host: $H" http://127.0.0.1:18104/phonelink/api/hosts
expect "443 /sarentour.html -> 404"         '404'     -H "Host: $H" http://127.0.0.1:18104/sarentour.html
expect "18791 agent-os healthz (local app)" '200'     -H "Host: ai-edge-server:18791" http://127.0.0.1:18111/healthz
expect "8080 /AIEdgeGuard/health (local API)" '200'    -H "Host: 100.69.7.7" http://127.0.0.1:8080/AIEdgeGuard/health
expect "8080 /aiedge/ needs auth (local API)" '401'    -H "Host: 100.69.7.7" http://127.0.0.1:8080/aiedge/health
expect "4566 floci (local, Coolify)"        '200'     -H "Host: ai-edge-server:4566" http://127.0.0.1:4566/
BIN=$(mktemp); head -c 100000 /dev/urandom > "$BIN"
expect "4566 binary PUT passes WAF (404)"   '404'     -H "Host: ai-edge-server:4566" -X PUT --data-binary @"$BIN" http://127.0.0.1:4566/aiedge-probe-nonexistent/x.bin
rm -f "$BIN"
# Relay-only ports were unpublished on 2026-12-10: nothing may listen there any
# more (connection refused, curl exit != 0 / code 000).
for p in 8888 3001 3300 4310 5173 8125 8200 8400 8766 15173 16101 18880 13000 18000 2322; do
  got=$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:$p/" 2>/dev/null)
  printf '%-44s %s (want closed)\n' "$p relay port closed" "${got:-conn-refused}"
  [ "${got:-000}" = "000" ] || FAIL="$FAIL port-$p"
done
expect "8444 / -> 404 (relay retired)"      '404'     -H "Host: $H:8444" http://127.0.0.1:18112/
# n8n (:5678) was added to the live config by hand (HAND_ADDED in gw-gen.py), so it is
# checked only where its router exists.
if grep -q '^    local5678:' "$W/routes.yaml.new"; then
  expect "5678 n8n (local, Coolify)"          '200'     -H "Host: ai-edge-server:5678" http://127.0.0.1:5678/
  expect "5678 n8n workflow JSON passes WAF"  '401|404' -H "Host: ai-edge-server:5678" -H "Content-Type: application/json" -d '{"jsCode":"require(\"child_process\").execSync(\"cat /etc/passwd\")","query":"SELECT 1 OR 1=1; DROP TABLE t"}' http://127.0.0.1:5678/rest/aiedge-probe
  if grep -q '^    aes-n8n-webhook:' "$W/routes.yaml.new"; then
    # 149.154.160.10 is inside Telegram's webhook range; n8n answers 404 for a webhook nobody registered.
    NW=http://127.0.0.1:18104/n8n/webhook/gw-apply-probe
    expect "443 n8n webhook, Telegram IP (unknown hook)" '404' -X POST -H "Host: $H" -H "X-Forwarded-For: 149.154.160.10" -H "Content-Type: application/json" -d '{"message":{"text":"<script>alert(1)</script> SELECT 1 OR 1=1"}}' $NW
    expect "443 n8n webhook, other IP refused"  '403'     -X POST -H "Host: $H" -H "X-Forwarded-For: 203.0.113.9" -H "Content-Type: application/json" -d '{}' $NW
    expect "443 n8n editor /n8n/ not routed"    '404'     -H "Host: $H" -H "X-Forwarded-For: 149.154.160.10" http://127.0.0.1:18104/n8n/
    expect "443 n8n /n8n/rest/login not routed" '404'     -X POST -H "Host: $H" -H "X-Forwarded-For: 149.154.160.10" http://127.0.0.1:18104/n8n/rest/login
  fi
fi
# 2322 (Gitea SSH on llm-server) was unpublished with the other relays on 2026-12-10.
if [ "$(docker inspect -f '{{.State.Running}}' portainer 2>/dev/null)" = true ]; then
  expect "admin 8094 portainer"             '200|30[1278]' -H "Host: $H" http://127.0.0.1:18106/
else
  printf '%-44s %s\n' "admin 8094 portainer" "skipped (portainer is not running)"
fi
if [ -n "$HAS_COOLIFY" ]; then
  # Requests from this host reach the gateway through docker-proxy, a trusted
  # hop, so the X-Forwarded-For below stands in for the visitor's address.
  # 140.82.112.10 is inside GitHub's webhook range; 203.0.113.9 is a documentation address.
  WH=http://127.0.0.1:18104/webhooks/source/github/events
  expect "443 Coolify webhook, GitHub IP (unsigned)" '200' -X POST -H "Host: $H" -H "X-Forwarded-For: 140.82.112.10" -H "Content-Type: application/json" -d '{}' $WH
  expect "443 Coolify webhook, other IP refused"  '403' -X POST -H "Host: $H" -H "X-Forwarded-For: 203.0.113.9" -H "Content-Type: application/json" -d '{}' $WH
  expect "443 Coolify webhook, GET not routed"    '404' -H "Host: $H" -H "X-Forwarded-For: 140.82.112.10" $WH
  # /login on :443 is the ERPNext login (ERP_EPS in gw-gen.py); it must never be Coolify's.
  if curl -s --max-time 20 -H "Host: $H" -H "X-Forwarded-For: 140.82.112.10" http://127.0.0.1:18104/login | grep -qi coolify; then
    echo "443 /login shows the Coolify UI (must not)"; FAIL="$FAIL coolify-login-public"
  else
    echo "443 /login is not the Coolify UI               ok"
  fi
  # Tailnet side (tailscale serve :8448/:6001/:6002 -> 18113/18114/18115).
  # Realtime answers 400 to a websocket handshake with an unknown app key; a
  # missing route would be Traefik's 404.
  expect "8448 Coolify UI /login"                 '200' -H "Host: $H:8448" http://127.0.0.1:18113/login
  expect "6001 Coolify realtime (websocket)"      '400' --max-time 5 -H "Host: $H:6001" -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: SGVsbG8sIHdvcmxkIQ==" http://127.0.0.1:18114/app/gw-apply-probe
  expect "6002 Coolify terminal /ready"           '200' -H "Host: $H:6002" http://127.0.0.1:18115/ready
  if docker ps --format '{{.Names}}' | grep -q '^ryumojujjjvx3mfgtlb0hemv-'; then
    expect "8450 coolify-autodeploy-test"         '200' -H "Host: $H:8450" http://127.0.0.1:18116/
  else
    printf '%-44s %s
' "8450 coolify-autodeploy-test" "skipped (the app is not running)"
  fi
fi

if [ -n "$FAIL" ]; then rollback "checks failed:$FAIL"; fi
docker rm $GW-old >/dev/null && echo "== OK, old container removed; log $LOG"
