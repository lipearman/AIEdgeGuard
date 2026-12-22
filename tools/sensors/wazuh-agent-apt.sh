#!/usr/bin/env bash
# Add Wazuh's 4.x apt repository on ai-edge-server and upgrade wazuh-agent, so
# later `apt upgrade` runs keep the agent patched. Run once with sudo:
#   sudo bash ~/wazuh-agent-apt.sh
# The agent stays on the 4.x line: 5.0 changed the agent-manager protocol, and
# the manager (container aiedge-wazuh-manager) runs 4.14.
set -euo pipefail
FPR=0DCFCA5547B19D2A6099506096B3EE5F29111145  # Wazuh.com (Wazuh Signing Key)
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
curl -fsSL -m 30 https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$T/key"
got=$(gpg --show-keys --with-colons "$T/key" 2>/dev/null | awk -F: '/^fpr:/{print $10; exit}')
[ "$got" = "$FPR" ] || { echo "Wazuh key fingerprint is $got, expected $FPR: stopping"; exit 1; }
gpg --dearmor < "$T/key" > "$T/wazuh.gpg"
install -m 644 "$T/wazuh.gpg" /usr/share/keyrings/wazuh.gpg

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list
# Never move to 5.x by accident, whatever repository offers it.
cat > /etc/apt/preferences.d/wazuh-agent-4x <<'EOF'
Package: wazuh-agent
Pin: version 5.*
Pin-Priority: -1
EOF

before=$(dpkg-query -W -f '${Version}' wazuh-agent)
apt-get update -o Dir::Etc::sourcelist=sources.list.d/wazuh.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0
apt-get install -y --only-upgrade wazuh-agent
after=$(dpkg-query -W -f '${Version}' wazuh-agent)
systemctl restart wazuh-agent
sleep 5
echo "wazuh-agent $before -> $after ($(systemctl is-active wazuh-agent))"
