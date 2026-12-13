#!/usr/bin/env bash
# Every minute: report whether Falco is alive. With "daily": refresh YARA rules, trim files.
set -u
B=~/aiedge-security/scanners; SPOOL=~/aiedge-sensors/data
export PYTHONPATH=$B
say() { python3 -c 'import sys; from common import status; status(sys.argv[1], sys.argv[2] == "1", sys.argv[3])' "$@"; }
if [ "$(docker inspect -f '{{.State.Running}}' aiedge-falco 2>/dev/null)" = true ]; then
  say falco 1 "Runtime behaviour of the host and all containers"
else
  say falco 0 "Falco container is not running"
fi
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
