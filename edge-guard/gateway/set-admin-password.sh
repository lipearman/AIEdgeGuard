#!/usr/bin/env bash
# Change the basic-auth password of "admin" on the gateway (EdgeGuard admin pages on :8443 and
# :8080, LegalHub review, CrowdSec UI). Run in a terminal on ai-edge-server as edgeadmin.
# Restarts the gateway: every app is away for about 10 seconds. Restores the old config on failure.
set -euo pipefail
umask 077
GW=aiedge-primary-gateway; H=ai-edge-server.tail923b9a.ts.net; W=~/aiedge-apps/gw; J=~/aiedge-apps/secrets/llm-auth-middlewares.json
[ -t 0 ] || { echo "Run this in a terminal (ssh -t)"; exit 1; }
read -rsp "New admin password (14+ characters): " A; echo; read -rsp "Again: " B; echo
[ "$A" = "$B" ] || { echo "Not the same; nothing changed"; exit 1; }
[ ${#A} -ge 14 ] && [ "$(printf %s "$A" | wc -c)" -le 72 ] || { echo "Use 14 to 72 characters; nothing changed"; exit 1; }
case "$A" in *[\"\\]*) echo 'Do not use " or \; nothing changed'; exit 1;; esac
HASH=$(printf '%s\n' "$A" | docker run --rm -i --network none --entrypoint caddy caddy:2.10-alpine hash-password)
[[ $HASH =~ ^\$2[aby]\$[0-9]+\$.{53}$ ]] || { echo "Could not create the hash; nothing changed"; exit 1; }
TS=$(date +%Y%m%d-%H%M%S); OLD=$W/routes.yaml.orig-$TS
docker exec "$GW" cat /etc/traefik/runtime/routes.yaml > "$OLD"; cp -p "$J" "$J.orig-$TS"
HASH=$HASH python3 - "$OLD" "$W/routes.yaml.pw" "$J" <<'PY'
import json, os, sys, yaml
source, target, secrets = sys.argv[1:]
entry = "admin:" + os.environ["HASH"]
def change(middlewares):
    n = 0
    for m in middlewares.values():
        users = (m.get("basicAuth") or {}).get("users") if isinstance(m, dict) else None
        for i, user in enumerate(users or []):
            if user.startswith("admin:"):
                users[i] = entry; n += 1
    return n
config = yaml.safe_load(open(source, encoding="utf-8"))
n = change(config["http"]["middlewares"])
assert n, "no admin entry found"
open(target, "w", encoding="utf-8").write(yaml.safe_dump(config, sort_keys=False, allow_unicode=True, width=1000))
data = json.load(open(secrets))
change(data.get("http", {}).get("middlewares") or data.get("middlewares") or data)
json.dump(data, open(secrets, "w"), indent=2)
print(f"{n} logins will change")
PY
IMAGE=$(docker inspect "$GW" -f '{{.Config.Image}}')
put() { docker run --rm --network none --entrypoint sh -v aiedge-primary-gateway-config:/c -v "$W:/src:ro" "$IMAGE" -c "cat /src/$(basename "$1") > /c/runtime/routes.yaml" && docker restart "$GW" >/dev/null; }
code() { printf 'user = "admin:%s"\n' "$1" | curl -s -K - -o /dev/null -m 20 -w '%{http_code}' -H "Host: $H" http://127.0.0.1:18107/aiedge/health; }
put "$W/routes.yaml.pw"; rm -f "$W/routes.yaml.pw"
for _ in $(seq 30); do r=$(code "$A" || true); [ "$r" = 200 ] && break; sleep 1; done
if [ "$r" = 200 ] && [ "$(code wrong-password)" = 401 ]; then
  echo "OK: the new password works and a wrong one is refused"
else
  echo "Check failed (got $r): restoring the old config"; put "$OLD"; mv "$J.orig-$TS" "$J"; exit 1
fi
