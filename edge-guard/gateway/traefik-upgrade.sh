#!/usr/bin/env bash
# Swap aiedge-primary-gateway to a new Traefik image; roll back if checks fail.
# Usage: edit NEWIMG, run on ai-edge-server as edgeadmin. Test the image first with a
# throwaway container on the same config (see the 2026-12-22 upgrade to v3.8.3).
set -uo pipefail
GW=aiedge-primary-gateway; NEWIMG=traefik:v3.8.3; H=ai-edge-server.tail923b9a.ts.net
LABEL=$(docker inspect $GW -f '{{index .Config.Labels "com.aiedge.deployment"}}')
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$@"; }
rollback() {
  echo "!! ROLLBACK: $1"; docker rm -f $GW >/dev/null 2>&1
  docker rename $GW-old $GW; docker update --restart unless-stopped $GW >/dev/null; docker start $GW >/dev/null && echo "old gateway restored"; exit 1; }
docker rm -f traefik-test >/dev/null 2>&1; docker volume rm traefik-test-plugins >/dev/null 2>&1
docker rm -f $GW-old >/dev/null 2>&1 || true
docker stop $GW >/dev/null && docker rename $GW $GW-old && docker update --restart no $GW-old >/dev/null
docker run -d --name $GW --restart unless-stopped --label com.aiedge.deployment="$LABEL" \
  -v aiedge-gateway_plugins_storage:/plugins-storage -v aiedge-primary-gateway-config:/etc/traefik:ro \
  -v aiedge-gateway-traefik-logs:/var/log/traefik --network aiedge-gateway_ingress \
  -p 127.0.0.1:18104:8092 -p 127.0.0.1:18105:8093 -p 127.0.0.1:18106:8094 -p 127.0.0.1:18101:8091 \
  -p 127.0.0.1:18107:8095 -p 127.0.0.1:18108:8096 -p 127.0.0.1:18109:8097 -p 127.0.0.1:18110:8098 \
  -p 127.0.0.1:18111:8099 -p 127.0.0.1:18112:8101 -p 127.0.0.1:18113:8102 -p 127.0.0.1:18114:8103 \
  -p 127.0.0.1:18115:8104 -p 127.0.0.1:18116:8105 -p 8080:8080 -p 5678:5678 -p 4566:4566 \
  $NEWIMG --configFile=/etc/traefik/runtime/traefik.yaml >/dev/null || rollback "docker run failed"
docker network connect aiedge-stage_stage $GW || rollback "net stage"
docker network connect --gw-priority -1 aiedge-apps $GW || rollback "net apps"
docker network connect --gw-priority -1 coolify $GW || rollback "net coolify"
for i in $(seq 1 30); do [ "$(code -H "Host: $H" http://127.0.0.1:18104/AIEdgeGuard/health)" = 200 ] && break; sleep 2; done
FAIL=""
chk() { local got; got=$(code "${@:3}"); printf '%-34s %s (want %s)\n' "$1" "$got" "$2"; [[ $got =~ ^($2)$ ]] || FAIL="$FAIL $1"; }
chk "443 /AIEdgeGuard/health" 200 -H "Host: $H" http://127.0.0.1:18104/AIEdgeGuard/health
chk "443 /AIEdgeGuard/alert-flow" 200 -H "Host: $H" http://127.0.0.1:18104/AIEdgeGuard/alert-flow
chk "443 / -> 404 (fallback)" 404 -H "Host: $H" http://127.0.0.1:18104/
chk "443 /erpnext/" '30[1278]' -H "Host: $H" http://127.0.0.1:18104/erpnext/
chk "443 /paperless/" '30[1278]' -H "Host: $H" http://127.0.0.1:18104/paperless/
chk "443 /legalhub/" 200 -H "Host: $H" http://127.0.0.1:18104/legalhub/
chk "443 /MetaTreader/" 200 -H "Host: $H" http://127.0.0.1:18104/MetaTreader/
chk "443 /claimplus/api/health" 200 -H "Host: $H" http://127.0.0.1:18104/claimplus/api/health
chk "443 /sarentour/health" 200 -H "Host: $H" http://127.0.0.1:18104/sarentour/health
chk "443 /labs/juice/ needs auth" 401 -H "Host: $H" http://127.0.0.1:18104/labs/juice/
chk "10000 ERPNext ping" 200 -H "Host: $H" http://127.0.0.1:18101/api/method/ping
chk "8443 /AIEdgeGuard/health" 200 -H "Host: $H" http://127.0.0.1:18107/AIEdgeGuard/health
chk "8445 private needs login" 401 -H "Host: $H" http://127.0.0.1:18105/AIEdgeGuard/
chk "8080 /agentsoffice/" '200|30[1278]' -H "Host: 100.69.7.7" http://127.0.0.1:8080/agentsoffice/
chk "14000 helpdesk" 200 -H "Host: ai-edge-server:14000" http://127.0.0.1:18110/api/health
chk "18791 agent-os" 200 -H "Host: ai-edge-server:18791" http://127.0.0.1:18111/healthz
[ -z "$FAIL" ] || rollback "checks failed:$FAIL"
docker inspect $GW -f 'running {{.Config.Image}}'; echo "OK (old container kept as $GW-old, stopped)"
