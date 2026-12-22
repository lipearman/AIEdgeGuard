#!/usr/bin/env bash
# Nightly: give older AI analyses what new ones have, Thai reasoning and
# remediation steps in both languages (app.translate_cli explain).
#
# Installed in edgeadmin's crontab on ai-edge-server, right after the daily
# LLM counter resets (00:05 UTC = 07:05 Asia/Bangkok):
#   5 0 * * * bash /home/edgeadmin/aiedge-security/scanners/explain-backfill.sh # edgeguard-explain
#
# It spends at most CALLS of the day's LLM calls; live analysis keeps the rest.
# The texts shared by the most incidents go first. Log: ~/aiedge-security/logs/explain-backfill.log
set -euo pipefail
CALLS="${CALLS:-50}"
API="$(docker ps --format '{{.Names}}' | grep -E '^api-kdz0ri6ufzyyfkqxpwgwz1h1$' | head -1)"
LOG="$HOME/aiedge-security/logs/explain-backfill.log"
mkdir -p "$(dirname "$LOG")"
{
  echo "=== $(date -u +%FT%TZ) calls=$CALLS"
  if [ -z "$API" ]; then echo "api container not running"; exit 0; fi
  timeout 3h docker exec "$API" python -m app.translate_cli explain --calls "$CALLS" --keep 0 --by cron-explain
} >> "$LOG" 2>&1
# Keep the log short.
tail -n 2000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
