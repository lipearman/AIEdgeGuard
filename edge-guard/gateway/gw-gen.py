#!/usr/bin/env python3
"""Generate ai-edge-server gateway config for the llm-server consolidation.

Reads the current static/routes files and writes *.new versions that add:
  entrypoints funnelroot10000 (:8091), tailroot8443 (:8095), tailroot8446 (:8096),
              local8080 (:8080), pilot (:80)
  routes      same paths as llm-server; apps still on llm-server go to the
              relay (sanuk-traefik :9000 on 100.99.80.84) with the Host header
              llm-server expects and X-AIEdge-Entry naming the original port.
Every router that faces clients runs CrowdSec first.
"""
import json
import sys

import yaml

static_in, routes_in, auth_json, out_dir = sys.argv[1:5]
H = "ai-edge-server.tail923b9a.ts.net"
LLM = "llm-server.tail923b9a.ts.net"
HOST = f"Host(`{H}`)"

st = yaml.safe_load(open(static_in, encoding="utf-8"))
eps = st["entryPoints"]
trusted = eps["funnelroot443"]["forwardedHeaders"]
for name, addr in {
    "funnelroot10000": ":8091",
    "tailroot8443": ":8095",
    "tailroot8446": ":8096",
    "tailroot8447": ":8097",
    "tail14000": ":8098",
    "tail18791": ":8099",
    "tail8444": ":8101",
    "tail8448": ":8102",   # Coolify UI
    "tail6001": ":8103",   # Coolify realtime (websocket)
    "tail6002": ":8104",   # Coolify terminal (websocket)
    "tail8450": ":8105",   # coolify-autodeploy-test
}.items():
    eps[name] = {"address": addr, "forwardedHeaders": dict(trusted)}
eps["local8080"] = {"address": ":8080"}
# Ports that were open directly on llm-server's LAN/tailnet IP; now served
# only here (published on all interfaces like :8080) and relayed to llm-server.
# Value = Host header to send (None keeps the client's Host).
# 2026-12-10: llm-server (100.99.80.84) is gone from the tailnet, so nothing is
# relayed any more. Only floci stays here: it moved to this server (Coolify) and
# keeps its entrypoint/port. Everything else that used to be relayed is dropped
# below together with the catch-all, so unknown paths answer 404 at once.
LOCAL_RELAYS = {
    "4566": None,             # floci (AWS SigV4 signs Host) -> Coolify, see LOCAL_MOVED
}
# Ports that were published on all interfaces only to relay to llm-server.
DEAD_PORTS = [
    "8888",    # car-damage-api
    "3001",    # LUNAR music web
    "3300",    # Gitea web
    "4310",    # softwarefactory office
    "5173",    # thai-id-ocr web
    "8125",    # decision-gateway UI
    "8200",    # Puy API
    "8400",    # decision-gateway API
    "8766",    # AIShop voice
    "15173",   # Shipfox dashboard
    "16101",   # Shipfox API
    "18880",   # InsureAI public trial
    "13000",   # floodwatch web
    "18000",   # floodwatch API
    "2322",    # Gitea SSH
]
# Ports from LOCAL_RELAYS whose app has since moved to this server (Coolify).
# Same entrypoint, CrowdSec and rate limit, but the router goes straight to
# the container by its network alias instead of the llm-server relay.
LOCAL_MOVED = {
    "4566": "http://floci-demo:4566",  # Coolify service floci-demo on network aiedge-apps (2026-12-08)
}
for port in LOCAL_RELAYS:
    eps[f"local{port}"] = {"address": f":{port}"}
# Gitea SSH: plain TCP passthrough (no HTTP, so no CrowdSec); llm-server's
# firewall lets only ai-edge-server reach 2322.
eps["tcp2322"] = {"address": ":2322"}
eps["pilot"] = {"address": ":80"}

cfg = yaml.safe_load(open(routes_in, encoding="utf-8"))
http = cfg["http"]
r, m, s = http["routers"], http["middlewares"], http["services"]
auth = json.load(open(auth_json, encoding="utf-8"))
m["labs-auth"] = auth["labs-auth"]
m["aiedge-auth"] = auth["aiedge-auth"]

# llm-server's :443 root was the portal, not EdgeGuard: "same paths" wins.
r.pop("public-root", None)
m.pop("root-to-mission", None)


def relay_mw(name, entry, host=LLM):
    # Always overwrite X-AIEdge-Entry: a client-supplied value must never
    # select another port's route set on the relay.
    hdrs = {"X-AIEdge-Entry": entry}
    if host:  # host=None keeps the client's Host header (AWS SigV4 signs it)
        hdrs = {"Host": host, **hdrs}
    m[name] = {"headers": {"customRequestHeaders": hdrs}}
    return name


s["llm-relay"] = {"loadBalancer": {"servers": [{"url": "http://100.99.80.84:9000"}]}}
for name, port in {"lab-juice": "lab-juice-shop:3000", "lab-dvwa": "lab-dvwa:80", "lab-php": "lab-php-cgi:80"}.items():
    s[name] = {"loadBalancer": {"servers": [{"url": f"http://{port}"}]}}

pub = ["crowdsec", "public-clear-private-auth"]

# ---- Funnel :443 -------------------------------------------------------
m["labs-slash"] = {"redirectRegex": {"regex": "^(https?://[^/]+/labs/(php|dvwa|juice))$", "replacement": "${1}/", "permanent": False}}
m["labs-root-redirect"] = {"redirectRegex": {"regex": "^(https?://[^/]+/labs/?)$", "replacement": f"https://{H}/labs/php/", "permanent": False}}
for lab, svc in {"php": "lab-php", "dvwa": "lab-dvwa", "juice": "lab-juice"}.items():
    m[f"strip-labs-{lab}"] = {"stripPrefix": {"prefixes": [f"/labs/{lab}"]}}
    r[f"aes-labs-{lab}"] = {
        "entryPoints": ["funnelroot443"],
        "rule": f"{HOST} && PathPrefix(`/labs/{lab}`)",
        "middlewares": pub + ["labs-auth", "labs-slash", f"strip-labs-{lab}"],
        "service": svc,
    }
r["aes-labs-root"] = {
    "entryPoints": ["funnelroot443"],
    "rule": f"{HOST} && (Path(`/labs`) || Path(`/labs/`))",
    "middlewares": pub + ["labs-auth", "labs-root-redirect"],
    "service": "lab-php",
}
r["relay-443-suno"] = {
    "entryPoints": ["funnelroot443"],
    "rule": f"{HOST} && (Path(`/suno/api`) || PathPrefix(`/suno/api/`))",
    "priority": 1000,
    "middlewares": pub + [relay_mw("relay-443-suno-headers", "443-suno")],
    "service": "llm-relay",
}
r["relay-443"] = {
    "entryPoints": ["funnelroot443"],
    "rule": f"{HOST} && PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub + [relay_mw("relay-443-headers", "")],
    "service": "llm-relay",
}

# ---- Funnel :10000 -----------------------------------------------------
r["relay-10000"] = {
    "entryPoints": ["funnelroot10000"],
    "rule": f"{HOST} && PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub + [relay_mw("relay-10000-headers", "10000")],
    "service": "llm-relay",
}

# ---- tailnet :8443 (EdgeGuard paths are served here, rest relayed) -------
r["tail8443-edgeguard"] = {
    "entryPoints": ["tailroot8443"],
    "rule": f"{HOST} && (Path(`/AIEdgeGuard`) || PathPrefix(`/AIEdgeGuard/`))",
    "middlewares": pub + ["strip-aiedge"],
    "service": "restored-edgeguard",
}
m["strip-aiedge-lower"] = {"stripPrefix": {"prefixes": ["/aiedge"]}}
r["tail8443-aiedge"] = {
    "entryPoints": ["tailroot8443"],
    "rule": f"{HOST} && (Path(`/aiedge`) || PathPrefix(`/aiedge/`))",
    "middlewares": pub + ["aiedge-auth", "strip-aiedge-lower"],
    "service": "restored-edgeguard",
}
r["relay-8443"] = {
    "entryPoints": ["tailroot8443"],
    "rule": f"{HOST} && PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub + [relay_mw("relay-8443-headers", "8443")],
    "service": "llm-relay",
}

# ---- tailnet :8446 (LiveKit signalling) ---------------------------------
r["relay-8446"] = {
    "entryPoints": ["tailroot8446"],
    "rule": f"{HOST} && PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub + [relay_mw("relay-8446-headers", "8446")],
    "service": "llm-relay",
}

# ---- tailnet :8447 (AI Call Center) --------------------------------------
r["relay-8447"] = {
    "entryPoints": ["tailroot8447"],
    "rule": f"{HOST} && PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub + [relay_mw("relay-8447-headers", "8447")],
    "service": "llm-relay",
}

# ---- tailnet :8444 (InsureAI staff app + Keycloak; was https://llm-server...:8444)
# tailscale serve --https=8444 -> 127.0.0.1:18112 -> :8101. Client Host kept:
# Keycloak (KC_HOSTNAME) and the web app (AUTH_URL) use fixed URLs anyway.
r["relay-8444"] = {
    "entryPoints": ["tail8444"],
    "rule": f"{HOST} && PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub + [relay_mw("relay-8444-headers", "8444", None)],
    "service": "llm-relay",
}

# ---- AI Helpdesk on ai-edge-server -------------------------------------
r.pop("relay-14000", None)
m.pop("relay-14000-headers", None)
s["ai-helpdesk"] = {"loadBalancer": {"servers": [{"url": "http://ai-helpdesk-web:3000"}]}}
r["tail14000-helpdesk"] = {
    "entryPoints": ["tail14000"],
    "rule": "PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub,
    "service": "ai-helpdesk",
}
r["local8080-helpdesk-vercel"] = {
    "entryPoints": ["local8080"],
    "rule": "Host(`llm-server-1.tail923b9a.ts.net`) && ClientIP(`100.108.200.6`) && (Path(`/api`) || PathPrefix(`/api/`))",
    "priority": 1000,
    "middlewares": ["gw-ratelimit-direct", *pub],
    "service": "ai-helpdesk",
}

# ---- local :8080 (LAN / tailnet, same shape as llm-server:8080) ---------
# http://ai-edge-server:8080 -> what http://llm-server:8080 served (CVAT,
# /analytics, apps); any other host -> what the FQDN/IP hosts served
# (agents-office catch-all + path apps).
r["local8080-short"] = {
    "entryPoints": ["local8080"],
    "rule": "Host(`ai-edge-server`) && PathPrefix(`/`)",
    "priority": 2,
    "middlewares": pub + [relay_mw("relay-8080-short-headers", "8080", "llm-server")],
    "service": "llm-relay",
}
r["local8080-other"] = {
    "entryPoints": ["local8080"],
    "rule": "PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub + [relay_mw("relay-8080-headers", "8080")],
    "service": "llm-relay",
}
# llm-server's Docker Traefik served /AIEdgeGuard and /aiedge on :8080 for the
# FQDN/IP hosts (not the short name). The old EdgeGuard API there is retired
# (2026-12-07), so these paths go to the live API here, same middlewares as :8443.
r["local8080-edgeguard"] = {
    "entryPoints": ["local8080"],
    "rule": "!Host(`ai-edge-server`) && (Path(`/AIEdgeGuard`) || PathPrefix(`/AIEdgeGuard/`))",
    "priority": 1000,
    "middlewares": pub + ["strip-aiedge"],
    "service": "restored-edgeguard",
}
r["local8080-aiedge"] = {
    "entryPoints": ["local8080"],
    "rule": "!Host(`ai-edge-server`) && (Path(`/aiedge`) || PathPrefix(`/aiedge/`))",
    "priority": 1000,
    "middlewares": pub + ["aiedge-auth", "strip-aiedge-lower"],
    "service": "restored-edgeguard",
}

# ---- pilot :80 (Attack Lab virtual hosts, docker-internal only) ----------
for host, svc in {"juicelab.lab.local": "lab-juice", "dvwa.lab.local": "lab-dvwa", "php.lab.local": "lab-php"}.items():
    r[f"pilot-{svc}"] = {
        "entryPoints": ["pilot"],
        "rule": f"Host(`{host}`)",
        "middlewares": ["crowdsec"],
        "service": svc,
    }

# ---- apps moved to ai-edge-server (cutover 2026-12-06) -------------------
# Same paths as llm-server.
# AiTradingHunter is off since 2026-12-25 (not used any more; its Coolify apps are stopped and
# its data is kept). To bring it back, delete the clean-up loop below, put this line in apps,
# and expect 200 again in gw-apply.sh:
#     "aith": ("/AiTradingHunter", "http://aitradinghunter:8800"),
for _d, _names in ((r, ("aes-aith", "local8080-aith")), (m, ("aith-slash", "aith-strip")), (s, ("aes-aith",))):
    for _n in _names:
        _d.pop(_n, None)
apps = {
    "metatrader": ("/MetaTreader", "http://hunting-web:8600"),
}
for name, (prefix, url) in apps.items():
    s[f"aes-{name}"] = {"loadBalancer": {"servers": [{"url": url}]}}
    m[f"{name}-slash"] = {"redirectRegex": {
        "regex": f"^(https?)://([^/]+){prefix}$", "replacement": f"${{1}}://${{2}}{prefix}/", "permanent": False}}
    m[f"{name}-strip"] = {"stripPrefix": {"prefixes": [prefix]}}
    r[f"aes-{name}"] = {
        "entryPoints": ["funnelroot443"],
        "rule": f"{HOST} && PathPrefix(`{prefix}`)",
        "priority": 1000,
        "middlewares": pub + [f"{name}-slash", f"{name}-strip"],
        "service": f"aes-{name}",
    }
    r[f"local8080-{name}"] = {
        "entryPoints": ["local8080"],
        "rule": f"PathPrefix(`{prefix}`)",
        "priority": 1000,
        "middlewares": pub + [f"{name}-slash", f"{name}-strip"],
        "service": f"aes-{name}",
    }

# ---- BotPress Newsroom (Coolify service botpress, 2026-12-23) -----------
# Next.js built with basePath /botpress, so the prefix is NOT stripped. Reached by
# the Coolify service name botpress-web on aiedge-apps (never name a Coolify service
# "api"/"web": restored-edgeguard is reached as plain http://api:8000).
s["aes-botpress"] = {"loadBalancer": {"servers": [{"url": "http://botpress-web:3000"}]}}
for _rn, _ep, _host in (("aes-botpress", "funnelroot443", f"{HOST} && "),
                        ("local8080-botpress", "local8080", "!Host(`ai-edge-server`) && ")):
    r[_rn] = {
        "entryPoints": [_ep],
        "rule": _host + "(Path(`/botpress`) || PathPrefix(`/botpress/`))",
        "priority": 1000,
        "middlewares": list(pub),
        "service": "aes-botpress",
    }

# ---- API apps moved from llm-server (2026-12-07) --------------------------
# Same router set as sanuk-traefik routes.yml had for them (Funnel :443):
#   /app        -> redirect /app/docs
#   /app/       -> redirect /app.html (static page, still on the llm-server portal)
#   /app/docs*  -> replacePathRegex (kept exactly, quirks included)
#   /app/*      -> strip /app
# /app.html must keep reaching the portal relay, so the proxy rule is
# Path(/app) || PathPrefix(/app/), never a bare PathPrefix(/app).
api_apps = {
    "claimplus": ("http://claimplus-api:3101", "^/claimplus/docs(?:/(.*))?$"),
    "sarentour": ("http://sarentour-api:8000", "^/sarentour/docs(.*)$"),
}
for app, (url, docs_re) in api_apps.items():
    s[f"aes-{app}"] = {"loadBalancer": {"servers": [{"url": url}]}}
    m[f"aes-{app}-to-docs"] = {"redirectRegex": {"regex": f"^https?://[^/]+/{app}$", "replacement": f"/{app}/docs"}}
    m[f"aes-{app}-to-html"] = {"redirectRegex": {"regex": f"^https?://[^/]+/{app}/$", "replacement": f"/{app}.html"}}
    m[f"aes-{app}-docs-rw"] = {"replacePathRegex": {"regex": docs_re, "replacement": "/${1}"}}
    m[f"aes-{app}-strip"] = {"stripPrefix": {"prefixes": [f"/{app}"]}}
    for suffix, rule, prio, mws in (
        ("entry", f"Path(`/{app}`)", 1100, [f"aes-{app}-to-docs"]),
        ("slash", f"Path(`/{app}/`)", 1100, [f"aes-{app}-to-html"]),
        ("docs", f"PathPrefix(`/{app}/docs`)", 1050, [f"aes-{app}-docs-rw"]),
        ("proxy", f"PathPrefix(`/{app}/`)", 1000, [f"aes-{app}-strip"]),
    ):
        r[f"aes-{app}-{suffix}"] = {
            "entryPoints": ["funnelroot443"],
            "rule": f"{HOST} && {rule}",
            "priority": prio,
            "middlewares": pub + mws,
            "service": f"aes-{app}",
        }

# ---- ERPNext (moved from llm-server 2026-12-07) on Funnel :10000 ----------
# Same paths llm-server's Caddy (main-gateway) sent to the ERPNext frontend.
# /demo, /forgemind and the :10000 root stay on llm-server (relay-10000).
# ERPNext is served on both Funnel ports: :443 (the main URL) and :10000.
ERP_EPS = ["funnelroot10000", "funnelroot443"]
s["aes-erpnext"] = {"loadBalancer": {"servers": [{"url": "http://erpnext-frontend:8080"}]}}
ERP_PATHS = ["/assets", "/app", "/desk", "/api/method", "/api/resource", "/api/v2", "/files",
             "/method", "/socket.io", "/login"]
erp_rule = " || ".join(f"Path(`{p}`) || PathPrefix(`{p}/`)" for p in ERP_PATHS)
erp_rule += " || Path(`/website_script.js`) || Path(`/favicon.ico`)"
r["aes-erpnext"] = {
    "entryPoints": list(ERP_EPS),
    "rule": f"{HOST} && ({erp_rule})",
    "priority": 1000,
    "middlewares": pub,
    "service": "aes-erpnext",
}
# relative target: Traefik sees plain http behind Tailscale, so an absolute
# ${1}/desk would send https visitors to http://
m["aes-erpnext-to-desk"] = {"redirectRegex": {"regex": "^https?://[^/]+/erpnext/?$", "replacement": "/desk", "permanent": False}}
m["aes-erpnext-strip"] = {"stripPrefix": {"prefixes": ["/erpnext"]}}
r["aes-erpnext-entry"] = {
    "entryPoints": list(ERP_EPS),
    "rule": f"{HOST} && (Path(`/erpnext`) || Path(`/erpnext/`))",
    "priority": 1100,
    "middlewares": pub + ["aes-erpnext-to-desk"],
    "service": "aes-erpnext",
}
r["aes-erpnext-prefixed"] = {
    "entryPoints": list(ERP_EPS),
    "rule": f"{HOST} && PathPrefix(`/erpnext/`)",
    "priority": 1050,
    "middlewares": pub + ["aes-erpnext-strip"],
    "service": "aes-erpnext",
}

# ERPNext realtime: the frontend nginx forces Origin: http://frontend on /socket.io but passes
# Host through, and Frappe realtime rejects Host != Origin ("Invalid origin"). Rewrite Host to
# the site name for /socket.io only (crowdsec runs first, on the real Host). 2026-12-16
m["aes-erpnext-socketio-host"] = {"headers": {"customRequestHeaders": {"Host": "frontend"}}}
r["aes-erpnext-socketio"] = {
    "entryPoints": list(ERP_EPS),
    "rule": f"{HOST} && (Path(`/socket.io`) || PathPrefix(`/socket.io/`))",
    "priority": 1010,
    "middlewares": pub + ["aes-erpnext-socketio-host"],
    "service": "aes-erpnext",
}

# ---- Coolify: GitHub webhook only (auto-deploy) on Funnel :443 ------------
# Coolify's UI and API stay tailnet-only (see "Coolify on the tailnet" below).
# GitHub has to reach exactly one endpoint to announce a push, so only that path
# and method are routed. Coolify checks the X-Hub-Signature-256 HMAC itself; the
# allowlist keeps everyone except GitHub's webhook senders away from it.
# Ranges: "hooks" in https://api.github.com/meta (read 2026-12-08). GitHub
# changes them rarely; if deliveries start failing with 403, refresh this list.
GITHUB_HOOK_IPS = ["192.30.252.0/22", "185.199.108.0/22", "140.82.112.0/20", "143.55.64.0/20",
                   "9.234.106.48/28", "9.234.98.160/28", "9.234.98.176/28",
                   "2a0a:a440::/29", "2606:50c0::/32"]
s["aes-coolify"] = {"loadBalancer": {"servers": [{"url": "http://coolify:8080"}]}}
# depth 1 = the rightmost X-Forwarded-For entry, which Tailscale writes (same as gw-ratelimit-xff)
m["aes-coolify-github-only"] = {"ipAllowList": {"sourceRange": GITHUB_HOOK_IPS, "ipStrategy": {"depth": 1}}}
r["aes-coolify-github-webhook"] = {
    "entryPoints": ["funnelroot443"],
    "rule": f"{HOST} && Path(`/webhooks/source/github/events`) && Method(`POST`)",
    "priority": 1000,
    "middlewares": pub + ["aes-coolify-github-only"],
    "service": "aes-coolify",
}

# ---- Coolify on the tailnet (UI :8448, realtime :6001, terminal :6002) -----
# tailscale serve --https=<port> -> 127.0.0.1:1811x -> the entrypoints above, so
# the admin UI gets the same rate limit, IP bans, throttle and access log as
# every other route. The browser opens the two websocket ports by number
# (PUSHER_PORT, terminal), so they keep their numbers on the tailnet side.
# AppSec is off here on purpose: the UI posts shell commands, compose files and
# env files, which the CRS rules score as attacks. IP reputation still applies.
no_waf = ["crowdsec-no-appsec", "public-clear-private-auth"]  # defined with the local relays below
for ep, name, port in (("tail8448", "aes-coolify", 8080),
                       ("tail6001", "aes-coolify-realtime", 6001),
                       ("tail6002", "aes-coolify-terminal", 6002)):
    s[name] = {"loadBalancer": {"servers": [{"url": f"http://coolify:{port}"}]}}
    r[f"{ep}-coolify"] = {
        "entryPoints": [ep],
        "rule": f"{HOST} && PathPrefix(`/`)",
        "priority": 1,
        "middlewares": list(no_waf),
        "service": name,
    }
# A Coolify app reaches the gateway by its network alias (General > Network
# aliases in Coolify), never by a host port mapping.
s["aes-coolify-autodeploy-test"] = {"loadBalancer": {"servers": [{"url": "http://coolify-autodeploy-test:80"}]}}
r["tail8450-autodeploy-test"] = {
    "entryPoints": ["tail8450"],
    "rule": f"{HOST} && PathPrefix(`/`)",
    "priority": 1,
    "middlewares": list(pub),
    "service": "aes-coolify-autodeploy-test",
}

# ---- tailnet http :18791 (agent-os; was http://llm-server:18791) ----------
s["aes-agent-os"] = {"loadBalancer": {"servers": [{"url": "http://agent-os-gateway:18791"}]}}
r["aes-agent-os"] = {
    "entryPoints": ["tail18791"],
    "rule": "PathPrefix(`/`)",
    "priority": 1,
    "middlewares": pub,
    "service": "aes-agent-os",
}

# ---- local relay ports (apps that stay on llm-server; see LOCAL_RELAYS) ---
# Were reachable directly on llm-server's LAN/tailnet IP; now only through this
# gateway (published on all interfaces like :8080), relayed with Host kept.
# Binary-upload APIs (S3 objects, images, audio): the AppSec WAF scores raw
# binary bodies as anomalies and blocks them, so these ports use a copy of the
# CrowdSec middleware with AppSec off. IP reputation / bans still apply.
BINARY_APIS = {"4566", "8888", "8200", "8766"}
import copy
# Stream mode: every 10 s the gateway fetches the changes to the ban list and looks addresses up in
# its own memory. All routers share one list. The live mode used before asked CrowdSec about every
# new address (about 0.1 s of CPU each), so a few hundred new addresses at once made the gateway
# slow and answer 403 to visitors nobody had banned (2026-12-29).
# A new ban or an unban takes up to 10 s. updateMaxFailure stays at its default 0: one failed fetch
# answers 403 to everyone until the next good one. A higher value would lose the existing bans
# when the gateway starts before CrowdSec (plugin 1.3.5 then asks only for changes).
for _cfg in m["crowdsec"]["plugin"].values():
    _cfg["crowdsecMode"] = "stream"
    _cfg["updateIntervalSeconds"] = 10
    _cfg.pop("defaultDecisionSeconds", None)  # live mode only
m["crowdsec-no-appsec"] = copy.deepcopy(m["crowdsec"])
for _cfg in m["crowdsec-no-appsec"]["plugin"].values():
    _cfg["crowdsecAppsecEnabled"] = False
pub_binary = ["crowdsec-no-appsec", "public-clear-private-auth"]
for port, host in LOCAL_RELAYS.items():
    if port in LOCAL_MOVED:
        # The input is the live config: drop the relay pieces this port had.
        r.pop(f"relay-{port}", None)
        m.pop(f"relay-{port}-headers", None)
        s[f"aes-local{port}"] = {"loadBalancer": {"servers": [{"url": LOCAL_MOVED[port]}]}}
        r[f"aes-local{port}"] = {
            "entryPoints": [f"local{port}"],
            "rule": "PathPrefix(`/`)",
            "priority": 1,
            "middlewares": list(pub_binary if port in BINARY_APIS else pub),
            "service": f"aes-local{port}",
        }
        continue
    r[f"relay-{port}"] = {
        "entryPoints": [f"local{port}"],
        "rule": "PathPrefix(`/`)",
        "priority": 1,
        "middlewares": (pub_binary if port in BINARY_APIS else pub) + [relay_mw(f"relay-{port}-headers", port, host)],
        "service": "llm-relay",
    }
# ---- routes added by hand on the live gateway ---------------------------
# n8n (port 5678, Coolify app n8n) got its entrypoint, router and service
# straight in the live config when it moved to this server, without CrowdSec.
# (paperless had hand-added routes too; it was removed on 2026-12-23.) This script
# does not build them (rule and service stay as they are live); it only makes
# them pass CrowdSec, the throttle and the rate limit like every other route.
# n8n has AppSec off: its editor posts workflows (JS code, SQL, shell commands,
# HTML) and the CRS rules block those. IP reputation / bans still apply.
HAND_ADDED = {
    "local5678": pub_binary,
}
HAND_ADDED_DIRECT_EPS = {"local5678"}  # published on all interfaces, no trusted X-Forwarded-For
for _name, _mws in HAND_ADDED.items():
    if _name in r:
        r[_name]["middlewares"] = list(_mws)
# n8n is reached by the network alias set in Coolify (General > Edit networking),
# never by the container name: that carries the deploy time and changes at every deploy.
if "n8n" in s:
    s["n8n"]["loadBalancer"]["servers"] = [{"url": "http://n8n:5678"}]
    # n8n webhooks, public on the Funnel so that Telegram can deliver bot updates:
    # https://<host>/n8n/webhook/... -> n8n /webhook/... (n8n has WEBHOOK_URL=https://<host>/n8n/).
    # Only POST, only the two webhook paths, only from Telegram's webhook ranges
    # (https://core.telegram.org/bots/webhooks). The editor and /rest stay on :5678
    # (LAN / tailnet). AppSec is off: chat messages are free text and a WAF block
    # makes Telegram retry the same update for hours. A workflow with another
    # webhook sender needs its address range added here.
    TELEGRAM_HOOK_IPS = ["149.154.160.0/20", "91.108.4.0/22"]
    m["aes-n8n-telegram-only"] = {"ipAllowList": {"sourceRange": TELEGRAM_HOOK_IPS, "ipStrategy": {"depth": 1}}}
    m["aes-n8n-webhook-strip"] = {"stripPrefix": {"prefixes": ["/n8n"]}}
    r["aes-n8n-webhook"] = {
        "entryPoints": ["funnelroot443"],
        "rule": f"{HOST} && Method(`POST`) && (PathPrefix(`/n8n/webhook/`) || PathPrefix(`/n8n/webhook-test/`))",
        "priority": 1000,
        "middlewares": pub_binary + ["aes-n8n-telegram-only", "aes-n8n-webhook-strip"],
        "service": "n8n",
    }
cfg["tcp"] = {
    "routers": {"gitea-ssh-2322": {"entryPoints": ["tcp2322"], "rule": "HostSNI(`*`)", "service": "gitea-ssh-2322"}},
    "services": {"gitea-ssh-2322": {"loadBalancer": {"servers": [{"address": "100.99.80.84:2322"}]}}},
}

# ---- PhoneLink (Coolify app, network alias phonelink, 2026-12-24) ----------
# The server knows its base path (server.basePath), so the prefix is NOT stripped.
# AppSec is off: SMS text is free text and the WAF would block messages. The rate limit,
# CrowdSec IP bans, the throttle and PhoneLink's own login limit apply.
s["aes-phonelink"] = {"loadBalancer": {"servers": [{"url": "http://phonelink:8080"}]}}
r["aes-phonelink"] = {
    "entryPoints": ["funnelroot443"],
    "rule": f"{HOST} && (Path(`/phonelink`) || PathPrefix(`/phonelink/`))",
    "priority": 1000,
    "middlewares": list(pub_binary),
    "service": "aes-phonelink",
}

# ---- Server dashboard on the :443 root (Coolify app ai-edge-dashboard, 2026-12-24) ----------
# Open to everyone, in two views. The dashboard's nginx serves the full data only for
# X-Dash-View: full; both routers set that header themselves, over whatever the visitor sent.
# :443 is a Funnel port, so aes-dashboard must match tailnet visitors only: everyone else falls
# through to aes-dashboard-public (no versions, app or container names). Tailscale overwrites
# X-Forwarded-For with the visitor's address (tailnet = 100.64.0.0/10 or fd7a:115c:a1e0::/48).
# The allowlist checks the address a second time (depth 1, same as aes-coolify-github-only).
s["aes-dashboard"] = {"loadBalancer": {"servers": [{"url": "http://ai-edge-dashboard:8080"}]}}
m["aes-dashboard-tailnet-only"] = {"ipAllowList": {
    "sourceRange": ["100.64.0.0/10", "fd7a:115c:a1e0::/48"], "ipStrategy": {"depth": 1}, "rejectStatusCode": 404}}
m["aes-dashboard-view-full"] = {"headers": {"customRequestHeaders": {"X-Dash-View": "full"}}}
m["aes-dashboard-view-public"] = {"headers": {"customRequestHeaders": {"X-Dash-View": "public"}}}
TAILNET_XFF = r"^(100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]+\.[0-9]+|fd7a:115c:a1e0:[0-9a-f:]+)$"
r["aes-dashboard"] = {
    "entryPoints": ["funnelroot443"],
    "rule": f"{HOST} && (Path(`/`) || PathPrefix(`/_dash/`)) && (Method(`GET`) || Method(`HEAD`))"
            f" && HeaderRegexp(`X-Forwarded-For`, `{TAILNET_XFF}`) && !HeaderRegexp(`Tailscale-Funnel-Request`, `.`)",
    "priority": 1000,
    "middlewares": pub + ["aes-dashboard-tailnet-only", "aes-dashboard-view-full"],
    "service": "aes-dashboard",
}
r["aes-dashboard-public"] = {
    "entryPoints": ["funnelroot443"],
    "rule": f"{HOST} && (Path(`/`) || PathPrefix(`/_dash/`)) && (Method(`GET`) || Method(`HEAD`))",
    "priority": 900,
    "middlewares": pub + ["aes-dashboard-view-public"],
    "service": "aes-dashboard",
}

# ---- Attack Lab off (2026-12-24) -------------------------------------------
# The containers are stopped; set True and start them again to bring the labs back.
LABS_ENABLED = False
if not LABS_ENABLED:
    _labs = {"lab-juice", "lab-dvwa", "lab-php"}
    for _n in [n for n, rt in r.items() if rt.get("service") in _labs]:
        del r[_n]
    for _n in _labs:
        s.pop(_n, None)
    for _n in ("labs-auth", "labs-slash", "labs-root-redirect", "strip-labs-php", "strip-labs-dvwa", "strip-labs-juice"):
        m.pop(_n, None)

# ---- rate limiting (roadmap: Rate limiting) --------------------------------
# 1. Baseline: every public HTTP router gets a per-client-IP Traefik rateLimit
#    before CrowdSec (cheap, in memory; floods never reach LAPI/AppSec).
#    Trusted-XFF entrypoints (Funnel / tailscale serve arrive from docker-proxy
#    172.30.42.1) key on the rightmost X-Forwarded-For entry, which Tailscale
#    writes; local entrypoints key on the TCP peer (Traefik strips client XFF
#    there). Private login entrypoints (8445, 8094) are left alone: the client
#    IP is not visible there, so one bucket would cover every user.
# 2. Per-IP throttle: the EdgeGuard `rate_limit` action writes a Redis key with
#    a TTL; aiedge-throttle (edge-guard/throttle) answers forwardAuth with 429
#    for throttled IPs over their rate. Reached via a failover service whose
#    fallback is ping@internal (200), so a dead throttle container fails OPEN.
#    2026-12-13: 50/200 -> 20/100. Over 6-13 Dec (27.5k requests) normal use never
#    dropped below 70 of the 100 tokens, see docs/rate-limiting.md.
RL_WEB = {"average": 20, "period": "1s", "burst": 100}
RL_BULK = {"average": 200, "period": "1s", "burst": 400}  # binary APIs (S3, uploads)
# One IPv6 customer gets a whole /64 and can use a new address for every request, so the
# limits count a /64 as one client. IPv4 is still counted per address.
BY_XFF = {"ipStrategy": {"depth": 1, "ipv6Subnet": 64}}
BY_PEER = {"ipStrategy": {"ipv6Subnet": 64}}
m["gw-ratelimit-xff"] = {"rateLimit": {**RL_WEB, "sourceCriterion": BY_XFF}}
m["gw-ratelimit-direct"] = {"rateLimit": {**RL_WEB, "sourceCriterion": BY_PEER}}
m["gw-ratelimit-direct-bulk"] = {"rateLimit": {**RL_BULK, "sourceCriterion": BY_PEER}}
# Requests open at the same time (slow requests, websockets): the rate limit does not see
# them. One limit per client, then one per router for a flood from many addresses, so one
# app that is full does not take the others down. Measured 2026-12-06..29: a real public
# client had at most 58 open, the Coolify UI (tailnet) 231. Over the limit: 429.
# depth 1000 finds no address, so every request of a router shares one counter. The default
# (the Host header) is not used: a client could pick a new counter by changing the port in it.
BY_ROUTER = {"ipStrategy": {"depth": 1000}}
INFLIGHT = {"": (100, 300), "-bulk": (300, 600)}  # -bulk: tailnet-only ports and binary APIs
for _sfx, (_client, _router) in INFLIGHT.items():
    m[f"gw-inflight-xff{_sfx}"] = {"inFlightReq": {"amount": _client, "sourceCriterion": BY_XFF}}
    m[f"gw-inflight-direct{_sfx}"] = {"inFlightReq": {"amount": _client, "sourceCriterion": BY_PEER}}
    m[f"gw-inflight-router{_sfx}"] = {"inFlightReq": {"amount": _router, "sourceCriterion": BY_ROUTER}}


def inflight(kind, bulk=False):
    sfx = "-bulk" if bulk else ""
    return [f"gw-inflight-{kind}{sfx}", f"gw-inflight-router{sfx}"]


st["ping"] = {"manualRouting": True}
eps["throttleauth"] = {"address": "127.0.0.1:8100", "forwardedHeaders": {"trustedIPs": ["127.0.0.1/32"]}}
m["edge-throttle"] = {"forwardAuth": {"address": "http://127.0.0.1:8100/check", "trustForwardHeader": True, "maxResponseBodySize": 4096}}
s["throttle-svc"] = {"loadBalancer": {
    "servers": [{"url": "http://aiedge-throttle:8080"}],
    "healthCheck": {"path": "/healthz", "interval": "2s", "timeout": "1s"},
}}
s["throttle-failover"] = {"failover": {"service": "throttle-svc", "fallback": "ping@internal"}}
r["aes-throttle-auth"] = {
    "entryPoints": ["throttleauth"],
    "rule": "PathPrefix(`/`)",
    "service": "throttle-failover",
    "observability": {"accessLogs": False},
}
XFF_EPS = {n for n, e in eps.items() if e.get("forwardedHeaders") and n != "throttleauth"}
DIRECT_EPS = {"local8080", "pilot"} | {f"local{p}" for p in LOCAL_RELAYS} | HAND_ADDED_DIRECT_EPS
CROWDSEC = ("crowdsec", "crowdsec-no-appsec")
OURS = {"edge-throttle", "gw-ratelimit-xff", "gw-ratelimit-direct", "gw-ratelimit-direct-bulk"}
OURS |= {n for n in m if n.startswith("gw-inflight-")}
limited = skipped = 0
for name, rt in r.items():
    # Hand-made routers that set their own limits are left exactly as they are:
    # gwtest-* (attack-lab tests on :8080 keep X-Forwarded-For limits, no throttle)
    # and routers with a gw-ratelimit-login-* limiter (CrowdSec web UI).
    if name.startswith("gwtest-") or any(str(x).startswith("gw-ratelimit-login-") for x in (rt.get("middlewares") or [])):
        skipped += 1
        continue
    # The input is the live config (already generated once): start clean.
    mws = [x for x in (rt.get("middlewares") or []) if x not in OURS]
    if "middlewares" in rt:
        rt["middlewares"] = mws
    hit = [i for i, x in enumerate(mws) if x in CROWDSEC]
    ep = set(rt.get("entryPoints") or [])
    if not hit or not ep:
        continue
    if ep <= XFF_EPS:
        rl = ["gw-ratelimit-xff"] + inflight("xff", all(e.startswith("tail") for e in ep))
    elif ep <= DIRECT_EPS:
        bulk = mws[hit[0]] == "crowdsec-no-appsec"
        rl = ["gw-ratelimit-direct-bulk" if bulk else "gw-ratelimit-direct"] + inflight("direct", bulk)
    else:
        skipped += 1
        continue
    i = hit[0]
    rt["middlewares"] = rl + mws[: i + 1] + ["edge-throttle"] + mws[i + 1:]
    limited += 1
# The CrowdSec UI (hand-added) has only basic auth. Its name is not in public DNS,
# but a forged Host header reaches it through the Funnel, so limit password
# guessing and let CrowdSec decisions apply. No AppSec: the UI shows attack
# strings. One router per entrypoint, because the client IP is found differently.
RL_LOGIN = {"average": 1, "period": "1s", "burst": 60}
if "aes-crowdsec-ui" in r:
    m["gw-ratelimit-login-xff"] = {"rateLimit": {**RL_LOGIN, "sourceCriterion": BY_XFF}}
    m["gw-ratelimit-login-direct"] = {"rateLimit": {**RL_LOGIN, "sourceCriterion": BY_PEER}}
    _ui = r["aes-crowdsec-ui"]
    for _n, _ep, _rl, _kind in (
        ("aes-crowdsec-ui", "funnelroot443", "gw-ratelimit-login-xff", "xff"),
        ("aes-crowdsec-ui-local", "local8080", "gw-ratelimit-login-direct", "direct"),
    ):
        r[_n] = {**_ui, "entryPoints": [_ep], "middlewares": [_rl, *inflight(_kind), "crowdsec-no-appsec", "edge-throttle", "crowdsec-ui-auth"]}
print(f"rate limit: {limited} routers limited, {skipped} private routers left alone")

def add_agents_office(http):
    routers, middlewares, services = (http[key] for key in ("routers", "middlewares", "services"))
    services["agents-office"] = {"loadBalancer": {"servers": [{"url": "http://agents-office-web:4520"}]}}
    middlewares["agents-office-strip"] = {"stripPrefix": {"prefixes": ["/agentsoffice"]}}
    middlewares["agents-office-entry"] = {"redirectRegex": {
        "regex": r"^(https?://[^/]+)/agentsoffice/?$",
        "replacement": "/agentsoffice/command-centre-v2.html",
    }}
    mappings = [("relay-443", "funnel"), ("local8080-other", "local")]
    for base, suffix in mappings:
        if base not in routers:
            continue
        parent = routers[base]
        protections = [m for m in parent["middlewares"] if not m.startswith("relay-")]
        host = "Host(`ai-edge-server.tail923b9a.ts.net`) && " if suffix == "funnel" else ""
        routers[f"agents-office-{suffix}-entry"] = {
            "entryPoints": parent["entryPoints"],
            "rule": host + "(Path(`/agentsoffice`) || Path(`/agentsoffice/`))",
            "priority": 1001,
            "middlewares": protections + ["agents-office-entry"],
            "service": "agents-office",
        }
        routers[f"agents-office-{suffix}"] = {
            "entryPoints": parent["entryPoints"], "rule": host + "PathPrefix(`/agentsoffice/`)",
            "priority": 1000, "middlewares": protections + ["agents-office-strip"],
            "service": "agents-office",
        }


add_agents_office(http)

def add_legalhub(http):
    routers, middlewares, services = (http[k] for k in ("routers","middlewares","services"))
    for name, host in [("legalhub-ai","legalhub-ai-api"),("legalhub-rag","legalhub-rag-web")]:
        services[name]={"loadBalancer":{"servers":[{"url":f"http://{host}:8000"}]}}
    middlewares["legalhub-ai-strip"]={"stripPrefix":{"prefixes":["/legalhub"]}}
    middlewares["legalhub-ai-slash"]={"redirectRegex":{"regex":r"^https?://[^/]+/legalhub$","replacement":"/legalhub/"}}
    middlewares["legalhub-ai-legacy-strip"]={"stripPrefix":{"prefixes":["/legalhub-rag"]}}
    for name,suffix in [("relay-443","funnel"),("local8080-other","local")]:
        parent=routers.get(name)
        if parent is None:      # relays retired: the routes stay as they are live
            continue
        protections=[m for m in parent["middlewares"] if not m.startswith("relay-")]
        host="Host(`ai-edge-server.tail923b9a.ts.net`) && " if suffix=="funnel" else ""
        def route(label,rule,priority,service,extra):
            routers[f"legalhub-{suffix}-{label}"]={
                "entryPoints":parent["entryPoints"],"rule":host+"("+rule+")","priority":priority,
                "middlewares":[*protections,*extra],"service":service}
        route("entry","Path(`/legalhub`)",1350,"legalhub-ai",["legalhub-ai-slash"])
        route("ai","PathPrefix(`/legalhub/`)",1250,"legalhub-ai",["legalhub-ai-strip"])
        legacy=(
            "Path(`/legalhub-rag/api/status`) || Path(`/legalhub-rag/api/stats`) || "
            "Path(`/legalhub-rag/api/corpus`) || Path(`/legalhub-rag/api/search`) || "
            "PathPrefix(`/legalhub-rag/api/deka/`) || Path(`/legalhub-rag/api/categories`) || "
            "Path(`/legalhub-rag/api/law-article`) || PathPrefix(`/legalhub-rag/api/test-session`)"
        )
        route("legacy-ai",legacy,1350,"legalhub-ai",["legalhub-ai-legacy-strip"])
        review=(
            "Path(`/legalhub-rag/review`) || PathPrefix(`/legalhub-rag/review/`) || "
            "Path(`/legalhub-rag/api/review`) || PathPrefix(`/legalhub-rag/api/review/`)"
        )
        route("review",review,1350,"legalhub-rag",["aiedge-auth"])
        route("rag","Path(`/legalhub-rag`) || PathPrefix(`/legalhub-rag/`)",1250,"legalhub-rag",[])


add_legalhub(http)

# ---- llm-server relays retired (host gone from the tailnet, 2026-12-10) -----
# The relay routers and the *-headers middlewares were only kept above as
# templates for the derived routes; drop them now. Unmatched paths then get
# Traefik's own 404 immediately instead of hanging until the dead relay times
# out, and the relay-only LAN ports stop being published (see gw-apply.sh).
_dropped = 0
for _n in list(r):
    if _n.startswith("relay-") or _n in ("local8080-short", "local8080-other"):
        r.pop(_n)
        _dropped += 1
for _n in list(m):
    if _n.startswith("relay-") and _n.endswith("-headers"):
        m.pop(_n)
s.pop("llm-relay", None)
cfg.pop("tcp", None)
for _p in DEAD_PORTS:
    eps.pop(f"local{_p}", None)
eps.pop("tcp2322", None)
print(f"relay retired: {_dropped} routers dropped, service llm-relay and tcp2322 removed")

# ---- Fallback on the public Funnel entrypoints (2026-12-22) -----------------
# A path no app claims got Traefik's own 404 without any middleware, so an IP
# that CrowdSec had already banned could go on probing (/.env, /.git/config ...)
# and only got 403 once it hit a real app. Send those paths through the same
# protections. No AppSec: there is no app behind them, and WAF alerts on junk
# paths would only cost LLM calls; CrowdSec's log scenarios still see them.
# The API answers 404 for the one fixed path, so no endpoint is reachable here.
m["fallback-not-found"] = {"replacePath": {"path": "/__edgeguard_not_found__"}}
for _ep in ("funnelroot443", "funnelroot10000"):
    r[f"public-fallback-{_ep.removeprefix('funnelroot')}"] = {
        "entryPoints": [_ep],
        "rule": "PathPrefix(`/`)",
        "priority": 1,
        "middlewares": ["gw-ratelimit-xff", *inflight("xff"), "crowdsec-no-appsec", "edge-throttle",
                        "public-clear-private-auth", "fallback-not-found"],
        "service": "restored-edgeguard",
    }

class NoAlias(yaml.SafeDumper):
    ignore_aliases = lambda self, data: True  # one dict is used in several middlewares


dump = lambda d: yaml.dump(d, Dumper=NoAlias, sort_keys=False, allow_unicode=True, width=1000)
open(f"{out_dir}/traefik.yaml.new", "w", encoding="utf-8").write(dump(st))
open(f"{out_dir}/routes.yaml.new", "w", encoding="utf-8").write(dump(cfg))
print("entrypoints:", ", ".join(eps))
print("routers:", len(r), "middlewares:", len(m), "services:", len(s))
