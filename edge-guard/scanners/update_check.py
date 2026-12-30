"""Daily check: which security tools, rule sets or OS packages have updates,
whether every daily backup ran, and whether the log of approvals and blocks is intact.

It only looks and reports; it installs nothing (the owner decides when to
update). The result goes to the spool as updates.json, which the API shows to
signed-in users on the Alert Flow page. Standard library only; runs as
edgeadmin (docker group, no sudo).
"""

import json
import re
import subprocess
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from common import SPOOL, now

RULES_MAX_DAYS = 7  # ET Open and the CrowdSec hub change almost daily

# Daily backups on this server: folder in ~/aiedge-backups -> name shown.
BACKUPS = {
    "aiedgeguard": "EdgeGuard", "erpnext": "ERPNext", "ai-helpdesk": "AI Helpdesk",
    "coolify": "Coolify", "n8n": "n8n", "botpress": "Botpress",
}
HEADS = Path.home() / "aiedge-security/decision-log-heads.txt"  # newest hash of each day's check
BACKUP_MAX_HOURS = 26  # they run once a day, 02:00-02:50 Thai time


def run(*args, timeout=180, text_in=None):
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=timeout, input=text_in)
        return done.stdout + done.stderr
    except (OSError, subprocess.SubprocessError):
        return ""


def ver(text):
    found = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in found.groups()) if found else None


def show(v):
    return ".".join(map(str, v)) if v else "?"


def releases(repo):
    """Stable release versions on GitHub, newest first."""
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/releases?per_page=30",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "edgeguard-update-check"},
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        items = json.loads(response.read(2_000_000))
    out = [ver(x["tag_name"]) for x in items if not x.get("prerelease") and not x.get("draft")]
    return sorted({v for v in out if v}, reverse=True)


def image_version(container, command, pattern=None):
    out = run("docker", "exec", container, *command, timeout=60)
    if pattern:
        found = re.search(pattern, out)
        out = found.group(1) if found else ""
    return ver(out)


def software(name, current, repo, note=""):
    """Newest release in the same major line, and any newer major line."""
    try:
        found = releases(repo)
    except Exception as exc:  # network or rate limit: say so, do not guess
        return {"name": name, "kind": "software", "current": show(current), "latest": "?",
                "state": "unknown", "note": f"ตรวจไม่ได้ ({type(exc).__name__})"}
    if not current or not found:
        return {"name": name, "kind": "software", "current": show(current), "latest": "?",
                "state": "unknown", "note": "อ่านเวอร์ชันไม่ได้"}
    same_major = [v for v in found if v[0] == current[0]]
    latest = same_major[0] if same_major else current
    newer_major = found[0] if found[0][0] > current[0] else None
    item = {"name": name, "kind": "software", "current": show(current), "latest": show(latest),
            "state": "update" if latest > current else "ok", "note": note}
    if newer_major:
        item["major"] = show(newer_major)
        if item["state"] == "ok":
            item["state"] = "major"
    # A minor line that stopped getting patches (Traefik 3.6 while 3.8 is out) is also an update.
    if item["state"] == "ok" and latest[:2] > current[:2]:
        item["state"] = "update"
    return item


def rules_age(name, container, path, note):
    out = run("docker", "exec", container, "stat", "-c", "%Y", path, timeout=30).strip()
    try:
        days = int((time.time() - int(out)) // 86400)
    except ValueError:
        return {"name": name, "kind": "rules", "state": "unknown", "current": "?", "latest": "",
                "note": "อ่านวันที่ของกฎไม่ได้"}
    return {"name": name, "kind": "rules", "current": f"อายุ {days} วัน", "latest": "",
            "state": "update" if days >= RULES_MAX_DAYS else "ok", "note": note}


def crowdsec_hub():
    # Refreshing the index only learns what is new; installed rules stay as they are.
    run("docker", "exec", "aiedge-gateway-crowdsec-1", "cscli", "hub", "update")
    out = run("docker", "exec", "aiedge-gateway-crowdsec-1", "cscli", "hub", "list", "-o", "raw")
    if not out:
        return {"name": "CrowdSec กฎ (hub)", "kind": "rules", "state": "unknown", "current": "?",
                "latest": "", "note": "อ่านรายการกฎไม่ได้"}
    # Raw rows are name,"status",version,...; the log lines above them repeat the same news.
    outdated = sorted({line.split(",")[0] for line in out.splitlines()
                       if ',"' in line and "update-available" in line.split(",", 1)[1]})
    return {"name": "CrowdSec กฎ (hub)", "kind": "rules", "current": f"{len(outdated)} รายการเก่า", "latest": "",
            "state": "update" if outdated else "ok", "note": ", ".join(outdated[:5])}


def os_packages():
    out = run("apt", "list", "--upgradable", timeout=60)
    names = [line.split("/")[0] for line in out.splitlines() if "/" in line and "upgradable" in line]
    risky = [n for n in names if n.startswith(("docker-ce", "containerd", "tailscale", "linux-"))]
    note = ""
    if risky:
        note = "รวม " + ", ".join(sorted(set(risky))[:6]) + " (ทำให้ container หรือ Funnel หยุดชั่วครู่)"
    return {"name": "แพ็กเกจระบบ (apt)", "kind": "os", "current": f"{len(names)} แพ็กเกจ", "latest": "",
            "state": "update" if names else "ok", "note": note}


def nuclei_version():
    """Nuclei runs as a pinned image from nuclei_scan.py (weekly), not as a
    container: read the pin. Its templates update themselves before each scan."""
    try:
        text = (Path(__file__).with_name("nuclei_scan.py")).read_text(encoding="utf-8")
        found = re.search(r'projectdiscovery/nuclei:v(\d+\.\d+\.\d+)', text)
        return ver(found.group(1)) if found else None
    except OSError:
        return None


def office_ip():
    """The office's public IP is in the policy's protected_ranges and in the
    CrowdSec exemption (no automatic blocks). It is an ISP address: warn when it
    changes."""
    name = "IP ออฟฟิศใน protected_ranges"
    try:
        request = urllib.request.Request("https://api.ipify.org", headers={"User-Agent": "edgeguard-update-check"})
        with urllib.request.urlopen(request, timeout=15) as response:
            ip = response.read(64).decode().strip()
    except Exception as exc:
        return {"name": name, "kind": "config", "state": "unknown", "current": "?", "latest": "",
                "note": f"หา IP สาธารณะไม่ได้ ({type(exc).__name__})"}
    policy = run("docker", "exec", "api-kdz0ri6ufzyyfkqxpwgwz1h1", "cat", "app/policy.yaml", timeout=30)
    if not policy:
        return {"name": name, "kind": "config", "state": "unknown", "current": ip, "latest": "",
                "note": "อ่าน policy ไม่ได้"}
    exempt = run("docker", "exec", "aiedge-gateway-crowdsec-1", "cat",
                 "/etc/crowdsec/parsers/s02-enrich/edgeguard-office.yaml", timeout=30)
    missing = [where for where, found in (
        ("protected_ranges ใน policy.yaml", f"- {ip}/32" in policy),
        ("edgeguard-office.yaml ของ CrowdSec", f'- "{ip}"' in (exempt or "")),
    ) if not found]
    return {"name": name, "kind": "config", "current": ip, "latest": "",
            "state": "update" if missing else "ok",
            "note": "IP สาธารณะเปลี่ยน: แก้ " + " และ ".join(missing) if missing else ""}


def backup_problem(daily, at):
    """Why the newest daily backup in this folder cannot be relied on, or ""."""
    try:
        good = (daily / "last-success").read_text(encoding="utf-8")
        stamp, count = good.split()[0], int(re.search(r"files=(\d+)", good).group(1))
        last = datetime.strptime(stamp, "%Y%m%d-%H%M%S").replace(tzinfo=UTC)
    except (OSError, IndexError, ValueError, AttributeError):
        return "ไม่พบชุดที่สำเร็จ"
    folder = daily / stamp
    if not folder.is_dir() or sum(1 for x in folder.iterdir() if x.stat().st_size) < count:
        return "ไฟล์ของชุดล่าสุดไม่ครบ"
    hours = (at - last).total_seconds() / 3600
    age = f"ชุดล่าสุดอายุ {hours:.0f} ชม."
    try:
        log = (daily / "backup.log").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        log = []
    ended = [line for line in log if re.match(r"\[[^]]+\] (ok|FAILED) ", line)]
    if ended and "] FAILED " in ended[-1]:
        return f"สำรองล้มเหลว {age}"
    return f"ขาดการสำรอง {age}" if hours > BACKUP_MAX_HOURS else ""


def backups(root=Path.home() / "aiedge-backups", at=None):
    at = at or datetime.now(UTC)
    bad = [f"{name}: {why}" for folder, name in BACKUPS.items()
           if (why := backup_problem(root / folder / "daily", at))]
    return {"name": "การสำรองข้อมูล", "kind": "backup", "latest": "",
            "current": f"ปกติ {len(BACKUPS) - len(bad)} จาก {len(BACKUPS)} ระบบ",
            "state": "update" if bad else "ok", "note": ", ".join(bad)}


def verify_log(known):
    """The log's own check, inside the API container. None = no answer."""
    out = run("docker", "exec", "-i", "api-kdz0ri6ufzyyfkqxpwgwz1h1", "python", "-m", "app.decision_log",
              "verify", "--known", "-", "--json", text_in=known)
    try:
        return json.loads(next(x for x in out.splitlines() if x.startswith("{")))
    except (StopIteration, ValueError):
        return None


def decision_log(heads=HEADS, verify=verify_log):
    """Check the hash chain of approvals and blocks against the hashes noted on earlier
    days, then note today's. They are kept outside the database, so a rebuilt log shows."""
    item = {"name": "บันทึกการอนุมัติและการบล็อก (hash chain)", "kind": "audit", "latest": "", "current": "?",
            "state": "update", "note": "ตรวจไม่ได้"}
    try:
        known = heads.read_text(encoding="utf-8") if heads.exists() else ""
        result = verify(known)
        if not result:
            return item
        item["current"] = f"{result['entries']} รายการ"
        if not result["ok"]:
            item["note"] = f"พบ {result['count']} จุดผิดปกติ: " + "; ".join(result["problems"][:3])
            return item
        if result["entries"]:
            with heads.open("a", encoding="utf-8") as handle:
                handle.write(f"{result['entries']} {result['head']} {now()}\n")
    except (OSError, KeyError, TypeError, UnicodeDecodeError):
        return item
    return item | {"state": "ok", "note": ""}


def main():
    items = [
        software("Traefik (gateway)", image_version("aiedge-primary-gateway", ["traefik", "version"]), "traefik/traefik"),
        software("CrowdSec", image_version("aiedge-gateway-crowdsec-1", ["cscli", "version"]), "crowdsecurity/crowdsec"),
        software("Suricata", image_version("aiedge-suricata", ["suricata", "-V"]), "OISF/suricata"),
        software("Wazuh manager", image_version("aiedge-wazuh-manager", ["/var/ossec/bin/wazuh-control", "info"]), "wazuh/wazuh"),
        # The agent on this host is an apt package (Wazuh's 4.x repository since 2026-12-22).
        software("Wazuh agent (เครื่องนี้)", ver(run("dpkg-query", "-W", "-f", "${Version}", "wazuh-agent", timeout=30)),
                 "wazuh/wazuh", "sudo apt upgrade"),
        software("Falco", image_version("aiedge-falco", ["falco", "--version"], r"Falco version: (\S+)"), "falcosecurity/falco"),
        software("Nuclei", nuclei_version(), "projectdiscovery/nuclei",
                 "แก้ IMAGE ใน nuclei_scan.py (template อัปเดตเองก่อนสแกนทุกครั้ง)"),
        rules_age("Suricata กฎ (ET Open)", "aiedge-suricata", "/var/lib/suricata/rules/suricata.rules",
                  "ปกติอัปเดตเองทุกวัน 06:30 น. ถ้าเก่า ดู ~/aiedge-security/logs/suricata-rules.log"),
        crowdsec_hub(),
        os_packages(),
        office_ip(),
        backups(),
        decision_log(),
    ]
    # Trivy's database and the YARA rules refresh themselves every day.
    result = {"checked_at": now(), "items": items,
              "pending": sum(1 for x in items if x["state"] == "update")}  # a new major line alone is no task
    path = SPOOL / "updates.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    temporary.chmod(0o644)
    temporary.replace(path)
    for x in items:
        print(f"{x['state']:8} {x['name']}: {x['current']} -> {x.get('latest') or '-'} {x.get('major', '')} {x['note']}")


if __name__ == "__main__":
    main()
