#!/usr/bin/env bash
# Suricata network IDS on ai-edge-server (Docker, no sudo; edgeadmin is in the docker group).
# Watches the gateway's Docker bridges (plain HTTP after TLS is terminated),
# tailscale0 (relay traffic to llm-server) and the uplink that holds the default route
# (wired or Wi-Fi). Re-run after moving networks: the IPv6 prefix in HOME_NET changes.
set -euo pipefail
IMG=jasonish/suricata:8.0  # 7.0 had its last release in July 2026; on 8.0 since 2026-12-22
NAME=aiedge-suricata
R=~/aiedge-sensors/suricata
mkdir -p "$R/etc" "$R/log"
chmod 755 ~/aiedge-sensors "$R" "$R/log"

br() { echo "br-$(docker network inspect "$1" -f '{{.Id}}' | cut -c1-12)"; }
INGRESS=$(br aiedge-gateway_ingress)
APPS=$(br aiedge-apps)
# Lowest-metric IPv4 default route = the uplink. Stop rather than run without watching it.
UPLINK=$(ip -j -4 route show default | python3 -c 'import json,sys; r=sorted(json.load(sys.stdin), key=lambda x: x.get("metric",0)); print(r[0]["dev"] if r else "")')
[ -n "$UPLINK" ] || { echo "no IPv4 default route: cannot tell which uplink to watch" >&2; exit 1; }
IFACES="$INGRESS $APPS tailscale0 $UPLINK"
# On-link global IPv6 prefixes of the uplink, plus Tailscale's own IPv6 range.
HOME6=$(ip -j -6 route show dev "$UPLINK" | python3 -c 'import json,sys; print(",".join(sorted({r["dst"] for r in json.load(sys.stdin) if r["dst"][0] in "23" and "/" in r["dst"]} | {"fd7a:115c:a1e0::/48"})))')
echo "interfaces: $IFACES"
echo "home IPv6: $HOME6"

# Start from the image's own config, then apply the EdgeGuard settings.
if [ ! -f "$R/etc/suricata.yaml.dist" ]; then
  docker run --rm --entrypoint sh -v "$R/etc:/out" "$IMG" -c 'cp -a /etc/suricata/. /out/ && cp /etc/suricata/suricata.yaml /out/suricata.yaml.dist'
fi
# cp -a inside the container leaves root as owner: hand it back to edgeadmin.
docker run --rm --entrypoint chown -v "$R/etc:/out" "$IMG" -R "$(id -u):$(id -g)" /out
cat > "$R/etc/edgeguard.rules" <<'RULE'
alert http any any -> any any (msg:"LACD controlled IDS validation"; flow:established,to_server; http.uri; content:"/lacd-ids-self-test"; classtype:misc-activity; priority:2; sid:1000001; rev:1;)
RULE
HOME6="$HOME6" python3 - "$R/etc" $IFACES <<'PY'
import os
import sys
from pathlib import Path
import yaml
etc, ifaces = Path(sys.argv[1]), sys.argv[2:]
c = yaml.safe_load((etc / "suricata.yaml.dist").read_text())
v = c["vars"]["address-groups"]
v["HOME_NET"] = "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,100.64.0.0/10," + os.environ["HOME6"] + "]"
# Funnel clients reach the gateway through docker-proxy, so on the bridge they
# appear as a private address: EXTERNAL_NET must be "any" or ET rules that
# expect $EXTERNAL_NET -> $HOME_NET would never fire for internet traffic.
v["EXTERNAL_NET"] = "any"
c["af-packet"] = [
    {"interface": name, "threads": 1, "cluster-id": 90 + i, "cluster-type": "cluster_flow",
     "defrag": True, "use-mmap": True, "tpacket-v3": True}
    for i, name in enumerate(ifaces)
]
c["runmode"] = "workers"
c["stats"] = {"enabled": True, "interval": 30}
c["stream"]["memcap"] = "64mb"
c["flow"]["memcap"] = "32mb"
c["default-rule-path"] = "/var/lib/suricata/rules"
c["rule-files"] = ["/var/lib/suricata/rules/suricata.rules", "/etc/suricata/edgeguard.rules"]
outputs = []
for output in c["outputs"]:
    if "eve-log" in output:
        output["eve-log"]["enabled"] = True
        output["eve-log"]["filename"] = "eve.json"
        output["eve-log"]["types"] = [
            {"alert": {"payload": True, "payload-buffer-size": "4kb", "payload-printable": True, "packet": True}},
            {"stats": {"totals": True, "threads": False}},
        ]
        outputs.append(output)
    elif "fast" in output or "stats" in output:
        outputs.append(output)
c["outputs"] = outputs
(etc / "suricata.yaml").write_text("%YAML 1.1\n---\n" + yaml.safe_dump(c, sort_keys=False))
print("config written")
PY

docker volume create aiedge-suricata-lib >/dev/null
echo "== rules (ET Open via suricata-update)"
docker run --rm --entrypoint suricata-update -v aiedge-suricata-lib:/var/lib/suricata -v "$R/etc:/etc/suricata" "$IMG" --no-test --no-reload 2>&1 | tail -3
echo "== config test"
docker run --rm --entrypoint suricata -v aiedge-suricata-lib:/var/lib/suricata -v "$R/etc:/etc/suricata" "$IMG" -T -c /etc/suricata/suricata.yaml 2>&1 | tail -3

docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --restart unless-stopped --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_NICE --memory 1g \
  --label com.aiedge.role=network-ids \
  -v aiedge-suricata-lib:/var/lib/suricata -v "$R/etc:/etc/suricata" -v "$R/log:/var/log/suricata" \
  "$IMG" -c /etc/suricata/suricata.yaml --af-packet >/dev/null
sleep 25
docker ps --filter name="$NAME" --format '{{.Names}} {{.Status}}'
docker logs --tail 5 "$NAME" 2>&1
ls -la "$R/log"
