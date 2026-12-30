#!/usr/bin/env bash
# Install or update the scanners on ai-edge-server (as edgeadmin, docker group; no sudo).
# Expects this folder at ~/aiedge-security/scanners. Safe to run again.
set -euo pipefail
B=~/aiedge-security; S=$B/scanners; SPOOL=~/aiedge-sensors/data
FALCO=falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e
umask 022; mkdir -p "$SPOOL/falco" "$SPOOL/findings" "$B/yara-rules"; chmod 700 "$B"; chmod +x "$S"/*.sh
cd "$S"
docker build -q -t aiedge-yara -f yara/Dockerfile . >/dev/null
bash housekeeping.sh daily
[ -s "$B/yara-rules/core.yar" ] || { echo "no YARA rules"; exit 1; }

# Check the rules before touching a running Falco.
F=(-v "$S/falco/falco.local.yaml:/etc/falco/config.d/zz-edgeguard.yaml:ro" -v "$S/falco/edgeguard_rules.yaml:/etc/falco/rules.d/edgeguard.yaml:ro")
docker run --rm --network none "${F[@]}" "$FALCO" falco -V /etc/falco/falco_rules.yaml -V /etc/falco/rules.d/edgeguard.yaml >/dev/null
docker rm -f aiedge-falco >/dev/null 2>&1 || true
# Falco sees every system call, so it needs these rights. No published port, no network.
docker run -d --name aiedge-falco --restart unless-stopped --network none --cpus 0.4 --memory 512m \
  --cap-drop ALL --cap-add SYS_ADMIN --cap-add SYS_RESOURCE --cap-add SYS_PTRACE --cap-add DAC_OVERRIDE \
  --security-opt apparmor=unconfined --log-opt max-size=5m --log-opt max-file=2 \
  -v /proc:/host/proc:ro -v /etc:/host/etc:ro -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
  -v /var/run/docker.sock:/host/var/run/docker.sock:ro -v "$SPOOL/falco:/spool" "${F[@]}" "$FALCO" >/dev/null

docker rm -f aiedge-yara >/dev/null 2>&1 || true
docker run -d --name aiedge-yara --user 0:0 --restart unless-stopped --network none --read-only --cpus 0.3 --memory 512m \
  --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges --log-opt max-size=2m --log-opt max-file=2 \
  -e EDGEGUARD_FINDINGS=/findings -v "$SPOOL/findings:/findings" -v "$B/yara-rules:/rules:ro" \
  -v ~/aiedge-apps/sarentour/uploads:/watch/sarentour:ro \
  -v ai-helpdesk-uploads:/watch/ai-helpdesk:ro \
  -v erpnext_sites:/watch/erpnext:ro aiedge-yara >/dev/null

# Schedules (UTC): 20:15 = 03:15 in Thailand, after the backups. Keeps other cron lines.
L=$B/logs; mkdir -p "$L"
{ crontab -l 2>/dev/null | grep -v '# edgeguard-scanners' || true
  echo "* * * * * bash $S/housekeeping.sh >/dev/null 2>&1 # edgeguard-scanners"
  echo "5 20 * * * bash $S/housekeeping.sh daily >> $L/housekeeping.log 2>&1 # edgeguard-scanners"
  echo "15 20 * * * cd $S && nice -n 15 python3 trivy_scan.py > $L/trivy.log 2>&1 # edgeguard-scanners"
  # Before the 07:00 pipeline test and the update check, so both see the day's rules (06:30 in Thailand).
  echo "30 23 * * * bash $S/suricata-rules.sh >> $L/suricata-rules.log 2>&1 # edgeguard-scanners"
  # Look for updates only; the owner installs them (Alert Flow shows the list).
  echo "20 0 * * * cd $S && python3 update_check.py > $L/update-check.log 2>&1 # edgeguard-scanners"
  # Only once the owner has approved it; see nuclei_scan.py.
  [ ! -e "$B/nuclei/own-ip-exemption-approved" ] || echo "0 22 * * 6 cd $S && nice -n 15 python3 nuclei_scan.py > $L/nuclei.log 2>&1 # edgeguard-scanners"
} | crontab -
echo "installed"
