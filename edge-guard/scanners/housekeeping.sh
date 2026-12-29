#!/usr/bin/env bash
# Every minute: report whether Falco is alive. With "daily": refresh YARA rules, trim files.
# Also every minute: rotate the gateway access log when it is large.
set -u
B=~/aiedge-security/scanners; SPOOL=~/aiedge-sensors/data
export PYTHONPATH=$B
say() { python3 -c 'import sys; from common import status; status(sys.argv[1], sys.argv[2] == "1", sys.argv[3])' "$@"; }
if [ "$(docker inspect -f '{{.State.Running}}' aiedge-falco 2>/dev/null)" = true ]; then
  say falco 1 "Runtime behaviour of the host and all containers"
else
  say falco 0 "Falco container is not running"
fi
# Gateway access log: over 100 MB, move it aside and let Traefik open a new one (USR1), then keep
# the 5 newest old files compressed. Checked every minute, because a flood can fill the disk
# between two daily runs. CrowdSec and the API follow the new file by themselves.
GW=${EDGEGUARD_GATEWAY:-aiedge-primary-gateway}
flock -n -E 0 ~/aiedge-security/logs/.gwlog.lock docker exec -e MAX="${ACCESS_LOG_MAX:-104857600}" "$GW" sh -c '
  cd /var/log/traefik || exit 1
  if [ "$(stat -c %s access.log 2>/dev/null || echo 0)" -gt "$MAX" ]; then
    mv access.log "access-$(date -u +%Y%m%dT%H%M%S).log" && kill -USR1 1
    echo "gateway access log rotated"; sleep 5
  fi
  for f in access-*.log; do [ -e "$f" ] && nice gzip -f "$f"; done
  ls -1 access-*.log.gz 2>/dev/null | sort -r | tail -n +6 | xargs -r rm -f
' || echo "gateway access log: rotation check failed"
[ "${1:-}" = daily ] || exit 0
# Falco opens the file for each write, so emptying it is safe. The API notices the smaller size.
[ "$(stat -c %s "$SPOOL/falco/events.jsonl" 2>/dev/null || echo 0)" -gt 52428800 ] && docker exec aiedge-falco sh -c ': > /spool/events.jsonl'
T=$(mktemp -d); chmod 755 "$T"; trap 'rm -rf "$T"' EXIT
if curl -fsSL -m 120 -o "$T/core.zip" https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip \
  && python3 -I -c 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); n=[x for x in z.namelist() if x.endswith(".yar")]; assert len(n)==1; open(sys.argv[2],"wb").write(z.read(n[0]))' "$T/core.zip" "$T/core.yar" \
  && docker run --rm --network none --read-only -v "$T:/t:ro" aiedge-yara python -c 'import yara; yara.compile("/t/core.yar")'; then
  install -m 644 "$T/core.yar" ~/aiedge-security/yara-rules/.new && mv ~/aiedge-security/yara-rules/.new ~/aiedge-security/yara-rules/core.yar
else
  echo "YARA rules not updated; the previous rules stay in use"
fi
