#!/usr/bin/env bash
# Daily Suricata rule update (ET Open). The new rules are downloaded next to the live ones,
# checked, and only then swapped in and loaded without a restart. If Suricata does not take
# them, the previous rules come back. A failed day changes nothing and is tried again the next
# day; update_check.py warns once the rules are 7 days old.
set -uo pipefail
C=${SURICATA_CONTAINER:-aiedge-suricata}
D=/var/lib/suricata; LIVE=$D/rules; NEW=$D/rules-new; OLD=$D/rules-previous
exec 9>"${TMPDIR:-/tmp}/edgeguard-suricata-rules.lock"; flock -n 9 || { echo "already running"; exit 0; }
in_c() { docker exec "$C" "$@"; }
fail() { echo "$(date -u +%FT%TZ) FAILED: $*"; exit 1; }
count() { in_c grep -c '^alert\|^drop\|^reject\|^pass' "$1/suricata.rules" 2>/dev/null || echo 0; }
# "<loaded> <failed>" as the running Suricata reports it
loaded() { in_c suricatasc -c ruleset-stats | python3 -c 'import json,sys; r=json.load(sys.stdin)["message"][0]; print(r["rules_loaded"], r["rules_failed"])' 2>/dev/null || echo "0 0"; }

before=$(count "$LIVE")
[ "$before" -gt 0 ] || fail "cannot read the current rules"
in_c timeout 600 nice -n 15 suricata-update --fail --no-test --no-reload -o "$NEW" >/dev/null 2>&1 || fail "download"
after=$(count "$NEW")
# A cut-off download must not switch detection off.
[ "$after" -ge $((before * 8 / 10)) ] || fail "only $after rules, had $before"

sum() { in_c sha256sum "$1/suricata.rules" | cut -c1-64; }
if [ "$(sum "$NEW")" = "$(sum "$LIVE")" ]; then
  in_c touch "$LIVE/suricata.rules"   # checked today: the age warning starts again
  echo "$(date -u +%FT%TZ) OK: no new rules ($after)"; exit 0
fi
in_c nice -n 15 suricata -T -c /etc/suricata/suricata.yaml -S "$NEW/suricata.rules" -l /tmp >/dev/null 2>&1 || fail "the new rules do not pass Suricata's own test"

in_c sh -c "rm -rf $OLD && cp -a $LIVE $OLD && cp $NEW/suricata.rules $LIVE/.new && mv $LIVE/.new $LIVE/suricata.rules" || fail "swap"
in_c timeout 900 suricatasc -c ruleset-reload-rules >/dev/null 2>&1
read -r ok bad <<<"$(loaded)"
if [ "$ok" -lt "$after" ] || [ "$bad" -ne 0 ]; then
  in_c sh -c "cp $OLD/suricata.rules $LIVE/.new && mv $LIVE/.new $LIVE/suricata.rules && touch -r $OLD/suricata.rules $LIVE/suricata.rules"
  in_c timeout 900 suricatasc -c ruleset-reload-rules >/dev/null 2>&1
  fail "Suricata loaded $ok of $after, $bad failed; previous rules are back ($(loaded))"
fi
echo "$(date -u +%FT%TZ) OK: $before -> $after rules, $ok loaded"
