"""Weekly Nuclei scan of our own public apps.

Pass 1 talks to the gateway port that Tailscale Funnel itself uses: same routes, same
WAF, same client address (ours). It does not go through the Funnel relays, which start
dropping our connections after a few thousand requests. Pass 2 does come from the
internet. Detection templates only: nothing that floods,
guesses passwords or changes data, and no third-party callback server.

Pass 1 runs with our own public IP on a temporary CrowdSec allowlist, so the apps
themselves are tested. Pass 2 repeats only what was found, without the allowlist,
to show whether the WAF stops it. A ban that pass 2 causes for our own IP is removed.

Because this exempts our own IP from CrowdSec for a while, it runs only after the owner
has agreed: touch ~/aiedge-security/nuclei/own-ip-exemption-approved, then install.sh.
"""

import fcntl
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import urllib.request
from pathlib import Path

from common import emit, status

IMAGE = "projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb"
WORK = Path.home() / "aiedge-security/nuclei"
HOST = "ai-edge-server.tail923b9a.ts.net"
PUBLIC = f"https://{HOST}"
ENTRY = f"http://{HOST}:18104"  # published on 127.0.0.1 only; what Funnel forwards to
APPS = {
    "/": "gateway",
    "/AIEdgeGuard/": "aiedgeguard",
    "/AiTradingHunter/": "aitradinghunter",
    "/MetaTreader/": "metatrader",
    "/claimplus/": "claimplus",
    "/sarentour/": "sarentour",
    "/erpnext/": "erpnext",
    "/paperless/": "paperless",
    "/agentsoffice/": "agents-office",
    "/legalhub/": "legalhub",
    "/legalhub-rag/": "legalhub-rag",
}
CROWDSEC = ["docker", "exec", "aiedge-gateway-crowdsec-1", "cscli"]
LIST = "edgeguard-nuclei"
APPROVED = WORK / "own-ip-exemption-approved"


def nuclei(arguments, output=None, timeout=600, stats=None, local_as=None):
    command = ["docker", "run", "--rm", "--name", "aiedge-nuclei", "--cpus", "0.5",
        "--memory", "1500m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--user", f"{os.getuid()}:{os.getgid()}", 
        *(["--network", "host", "--add-host", f"{HOST}:127.0.0.1"] if local_as
          else ["--dns", "8.8.8.8", "--dns", "1.1.1.1"]),
        "-e", "HOME=/work/home", "-v", f"{WORK}:/work", IMAGE, "-ud", "/work/templates",
        *arguments]  # fmt: skip
    if local_as:  # the same headers Funnel adds
        command += ["-H", f"X-Forwarded-For: {local_as}", "-H", "X-Forwarded-Proto: https"]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except BaseException:  # stopping the docker client does not stop the container
        subprocess.run(["docker", "kill", "aiedge-nuclei"], capture_output=True)
        raise
    if done.returncode:
        raise RuntimeError(done.stderr.strip()[-300:])
    if stats:
        (WORK / f"{stats}.stats").write_text(done.stdout + done.stderr)
    if output is None:
        return []
    path = WORK / output
    return [json.loads(x) for x in path.read_text().splitlines() if x] if path.exists() else []


def coverage(name) -> tuple[int, int, int]:
    """Requests sent, planned and failed, from Nuclei's own last statistics line."""
    last = {}
    for line in (WORK / f"{name}.stats").read_text().splitlines():
        if line.startswith("{") and '"requests"' in line:
            last = json.loads(line)
    return tuple(int(last.get(k) or 0) for k in ("requests", "total", "errors"))


# All apps share one host name, so "skip a host after 30 errors" would silently
# drop every app; -nmhe turns that off.
COMMON = ["-nmhe", "-duc", "-ni", "-nc", "-silent", "-omit-raw", "-timeout", "15", "-retries", "1",
    "-etags", "dos,intrusive,fuzz,bruteforce,default-login", "-pt", "http",
    "-H", "User-Agent: Mozilla/5.0 (compatible; EdgeGuard-self-scan)"]  # fmt: skip


def public_ip() -> str:
    with urllib.request.urlopen("https://api.ipify.org", timeout=15) as response:
        return str(ipaddress.ip_address(response.read(64).decode().strip()))


def allow(ip):
    subprocess.run([*CROWDSEC, "allowlists", "create", LIST, "-d", "Weekly self-scan"], capture_output=True)
    subprocess.run(
        [*CROWDSEC, "allowlists", "add", LIST, ip, "-e", "5h", "-d", "Weekly self-scan"],
        check=True, capture_output=True,
    )  # fmt: skip


def disallow():
    subprocess.run([*CROWDSEC, "allowlists", "delete", LIST], capture_output=True)


def banned(ip) -> bool:
    done = subprocess.run(
        [*CROWDSEC, "decisions", "list", "--ip", ip, "-o", "json"],
        check=True, capture_output=True, text=True,
    )  # fmt: skip
    return bool(json.loads(done.stdout or "null"))


def app_path(url: str) -> str:
    path = "/" + re.sub(r"^https?://[^/]+/?", "", url)
    return next(p for p in sorted(APPS, key=len, reverse=True) if path.startswith(p))


def asset_of(url: str) -> str:
    return APPS[app_path(url)]


def main():
    nuclei(["-ut"])
    (WORK / "targets.txt").write_text("".join(f"{ENTRY}{p}\n" for p in APPS))
    for old in ("found.jsonl", "waf.jsonl", "again.txt"):
        (WORK / old).unlink(missing_ok=True)
    ip = public_ip()
    banned_before = banned(ip)
    incomplete = []
    allow(ip)
    try:
        # Two sets: exploited-in-the-wild CVEs, and exposed files / bad settings.
        # Together they end before the exemption does (5 hours).
        for name, choice, limit in (
            ("kev", ["-tags", "kev", "-severity", "high,critical"], 6000),
            ("exposure", ["-tags", "exposure,misconfig", "-severity", "medium,high,critical"], 11000),
        ):
            nuclei([*COMMON, *choice, "-l", "/work/targets.txt", "-rl", "10", "-c", "5",
                    "-stats", "-sj", "-si", "30",
                    "-jsonl-export", f"/work/{name}.jsonl"], None, limit, name, ip)  # fmt: skip
            sent, planned, errors = coverage(name)
            print(f"{name}: {sent}/{planned} requests, {errors} errors", flush=True)
            if not planned or sent < planned * 0.9 or errors > sent * 0.2:
                incomplete.append(name)
    finally:
        disallow()
    found = {}
    for name in ("kev", "exposure"):
        path = WORK / f"{name}.jsonl"
        for line in path.read_text().splitlines() if path.exists() else []:
            item = json.loads(line)
            url = re.sub(r"^https?://[^/]+", PUBLIC, item.get("matched-at") or item["url"])
            found[(item["template-id"], url)] = item
        path.unlink(missing_ok=True)
    print(f"{len(found)} matches; repeating them from the internet", flush=True)
    passed_waf = set()
    try:
        for template, url in found:
            target = PUBLIC + app_path(url)  # the template adds its own path
            again = nuclei([*COMMON, "-id", template, "-u", target, "-rl", "2",
                            "-jsonl-export", "/work/waf.jsonl"], "waf.jsonl", 600)  # fmt: skip
            if again:
                passed_waf.add((template, url))
            (WORK / "waf.jsonl").unlink(missing_ok=True)
    finally:
        if not banned_before and banned(ip):
            subprocess.run([*CROWDSEC, "decisions", "delete", "--ip", ip], capture_output=True)
    for (template, url), item in found.items():
        info = item.get("info") or {}
        reachable = (template, url) in passed_waf
        severity = info.get("severity", "medium")
        if not reachable and severity in ("high", "critical"):
            severity = "medium"  # real, but the WAF answers first
        cves = (info.get("classification") or {}).get("cve-id") or []
        emit("nuclei", severity, info.get("name", template), asset_of(url),
             f"{template}|{url}|{reachable}", {
                "tool": "Nuclei scan from the internet",
                "template": template,
                "path": re.sub(r"^https?://[^/]+", "", url)[:200],
                "description": str(info.get("description", ""))[:400],
                "blocked_by_waf": not reachable,
             }, [c.upper() for c in cves])  # fmt: skip
        print(severity, template, asset_of(url), "waf:", "passed" if reachable else "blocked", flush=True)
    status("nuclei", not incomplete, ("INCOMPLETE SCAN, " if incomplete else "") + f"{len(APPS)} public apps checked, {len(found)} findings, {len(passed_waf)} pass the WAF")


if __name__ == "__main__":
    os.umask(0o077)
    for name in ("templates", "home"):
        (WORK / name).mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # so the exemption is removed
    if not APPROVED.exists():
        sys.exit(f"Not run: the owner has not approved the temporary exemption ({APPROVED})")
    with (WORK / ".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            main()
        except Exception as exc:
            status("nuclei", False, f"Scan failed: {type(exc).__name__}")
            print(f"FAILED {type(exc).__name__}: {exc}", flush=True)
            sys.exit(1)
