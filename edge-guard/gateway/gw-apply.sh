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
# Ports relayed to apps that stay on llm-server (must match LOCAL_RELAYS in gw-gen.py)
# plus Gitea SSH; published on all interfaces like :8080.
LOCAL_PORTS="5678 4566 8888 3001 3300 4310 5173 8125 8200 8400 8766 15173 16101 18880 13000 18000 2322"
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
expect "443 / -> portal (relay)"            '200|30[1278]' -H "Host: $H" http://127.0.0.1:18104/
expect "443 /claimplus.html (relay)"        '200'     -H "Host: $H" http://127.0.0.1:18104/claimplus.html
expect "443 /AiTradingHunter/ (local app)"  '200'   -H "Host: $H" http://127.0.0.1:18104/AiTradingHunter/
expect "443 /suno/api/health (relay)"       '200'     -H "Host: $H" http://127.0.0.1:18104/suno/api/health
expect "443 /labs/juice/ needs auth"      '401'     -H "Host: $H" http://127.0.0.1:18104/labs/juice/
expect "443 spoofed entry stays on 443 set" '200|30[1278]' -H "Host: $H" -H "X-AIEdge-Entry: 8080" http://127.0.0.1:18104/claimplus.html
expect "10000 / (relay)"                    '200|30[1278]' -H "Host: $H" http://127.0.0.1:18101/
expect "10000 /forgemind/ (relay)"          '200|30[1278]' -H "Host: $H" http://127.0.0.1:18101/forgemind/
expect "10000 ERPNext /api/method/ping"     '200'     -H "Host: $H" http://127.0.0.1:18101/api/method/ping
expect "10000 ERPNext /login"               '200'     -H "Host: $H" http://127.0.0.1:18101/login
expect "10000 ERPNext /erpnext -> /desk"    '30[1278]' -H "Host: $H" http://127.0.0.1:18101/erpnext
expect "8443 /AIEdgeGuard/health"           '200'     -H "Host: $H" http://127.0.0.1:18107/AIEdgeGuard/health
expect "8443 /aiedge/ needs auth"           '401'     -H "Host: $H" http://127.0.0.1:18107/aiedge/health
expect "8443 /demo/ (relay)"                '200|30[1278]' -H "Host: $H" http://127.0.0.1:18107/demo/
expect "8445 private needs login"           '401'     -H "Host: $H" http://127.0.0.1:18105/AIEdgeGuard/
expect "8080 short host -> CVAT (relay)"    '200'     -H "Host: ai-edge-server" http://127.0.0.1:8080/
# agents-office moved from llm-server to Coolify on 2026-12-08: it is under /agentsoffice/ now, and
# "/" with a host name other than ai-edge-server has nothing behind it any more (502 from the relay).
expect "8080 /agentsoffice/ (local, Coolify)"   '200|30[1278]' -H "Host: 100.69.7.7" http://127.0.0.1:8080/agentsoffice/
expect "8080 /MetaTreader/ (relay)"         '200|401' -H "Host: 100.69.7.7" http://127.0.0.1:8080/MetaTreader/
expect "8447 call center (relay)"           '200|30[1278]' -H "Host: $H" http://127.0.0.1:18109/
expect "14000 helpdesk"                     '200'     -H "Host: ai-edge-server:14000" http://127.0.0.1:18110/api/health
expect "443 /claimplus/api/health (local app)" '200'   -H "Host: $H" http://127.0.0.1:18104/claimplus/api/health
expect "443 /claimplus -> /claimplus/docs"  '30[1278]' -H "Host: $H" http://127.0.0.1:18104/claimplus
expect "443 /sarentour/health (local app)"  '200'     -H "Host: $H" http://127.0.0.1:18104/sarentour/health
expect "443 /sarentour.html (portal relay)" '200'     -H "Host: $H" http://127.0.0.1:18104/sarentour.html
expect "18791 agent-os healthz (local app)" '200'     -H "Host: ai-edge-server:18791" http://127.0.0.1:18111/healthz
expect "8080 /AIEdgeGuard/health (local API)" '200'    -H "Host: 100.69.7.7" http://127.0.0.1:8080/AIEdgeGuard/health
expect "8080 /aiedge/ needs auth (local API)" '401'    -H "Host: 100.69.7.7" http://127.0.0.1:8080/aiedge/health
expect "4566 floci (local, Coolify)"        '200'     -H "Host: ai-edge-server:4566" http://127.0.0.1:4566/
expect "8888 car-damage (relay, needs auth)" '401'    -H "Host: ai-edge-server:8888" http://127.0.0.1:8888/
expect "3001 LUNAR (relay)"                 '200'     -H "Host: ai-edge-server:3001" http://127.0.0.1:3001/
expect "3300 Gitea (relay)"                 '200'     -H "Host: ai-edge-server:3300" http://127.0.0.1:3300/
expect "4310 office (relay, Host llm-server)" '303'   -H "Host: ai-edge-server:4310" http://127.0.0.1:4310/
expect "8125 decision UI (relay, login)"    '401'     -H "Host: ai-edge-server:8125" http://127.0.0.1:8125/
expect "8200 Puy API (relay, POST only)"    '501'     -H "Host: ai-edge-server:8200" http://127.0.0.1:8200/
expect "8400 decision API (relay, key)"     '401'     -H "Host: ai-edge-server:8400" http://127.0.0.1:8400/
expect "8766 AIShop voice (relay)"          '404'     -H "Host: ai-edge-server:8766" http://127.0.0.1:8766/
expect "15173 Shipfox dashboard (relay)"    '200'     -H "Host: ai-edge-server:15173" http://127.0.0.1:15173/
expect "16101 Shipfox API (relay)"          '404'     -H "Host: ai-edge-server:16101" http://127.0.0.1:16101/
expect "18880 InsureAI trial (relay)"       '307'     -H "Host: ai-edge-server:18880" http://127.0.0.1:18880/
expect "13000 floodwatch web (relay)"       '200'     -H "Host: ai-edge-server:13000" http://127.0.0.1:13000/
expect "18000 floodwatch API (relay)"       '200'     -H "Host: ai-edge-server:18000" http://127.0.0.1:18000/api/system/data-readiness
expect "8444 InsureAI Keycloak realm (relay)" '200'   -H "Host: $H:8444" http://127.0.0.1:18112/auth/realms/insureai
BIN=$(mktemp); head -c 100000 /dev/urandom > "$BIN"
expect "8888 binary POST passes WAF (401)"  '401'     -H "Host: ai-edge-server:8888" --data-binary @"$BIN" http://127.0.0.1:8888/predict
expect "4566 binary PUT passes WAF (404)"   '404'     -H "Host: ai-edge-server:4566" -X PUT --data-binary @"$BIN" http://127.0.0.1:4566/aiedge-probe-nonexistent/x.bin
rm -f "$BIN"
# paperless (Funnel :443) and n8n (:5678) were added to the live config by hand (HAND_ADDED in
# gw-gen.py), so they are checked only where those routers exist. The 403 is CrowdSec's WAF.
if grep -q '^    aes-paperless:' "$W/routes.yaml.new"; then
  expect "443 /paperless/ (local, Coolify)"   '200|30[1278]' -H "Host: $H" http://127.0.0.1:18104/paperless/
  expect "443 /paperless-gpt/ needs auth"     '401'     -H "Host: $H" http://127.0.0.1:18104/paperless-gpt/
  expect "443 /paperless/ attack blocked by WAF" '403'  -H "Host: $H" "http://127.0.0.1:18104/paperless/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
fi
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
ssh2322=$(timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/2322; head -c 7 <&3' 2>/dev/null)
printf '%-44s %s (want SSH-2.0)\n' "2322 Gitea SSH (tcp)" "$ssh2322"; [ "$ssh2322" = "SSH-2.0" ] || FAIL="$FAIL ssh2322"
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
  expect "443 Coolify UI /login not routed"       '404' -H "Host: $H" -H "X-Forwarded-For: 140.82.112.10" http://127.0.0.1:18104/login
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
pilot=$(docker run --rm --network aiedge-apps curlimages/curl:latest -s -o /dev/null -w '%{http_code}' -H 'Host: juicelab.lab.local' http://$GW:80/ 2>/dev/null || echo skip)
echo "pilot juicelab.lab.local                     $pilot (want 200)"

if [ -n "$FAIL" ]; then rollback "checks failed:$FAIL"; fi
docker rm $GW-old >/dev/null && echo "== OK, old container removed; log $LOG"
