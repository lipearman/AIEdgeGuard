"""One PDF report per attack on the web gateway, written by the system itself.

A report covers one visit: the requests of one outside address with no pause longer
than QUIET. It is written once the address has been silent that long, so it holds the
whole visit; a later return gets its own report. Request logs are kept for 7 days and
the PDF stays in the database, so it also keeps the evidence.

Only alerts of the gateway (CrowdSec rules and the WAF) that the AI read as an attack
count, with the attack types and confidence of policy.yaml. Everything in the text is
taken from stored records; no AI call is made here.
"""

import asyncio
import hashlib
import html
import ipaddress
import re
import sys
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote_plus

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app import identity, knowledge
from app.agents.decider import AUTO_LABEL
from app.agents.decision import _ip_in_ranges, load_policy
from app.config import settings
from app.integrations import db

router = APIRouter(prefix="/api/v1/reports", tags=["Reports"])
TH = timedelta(hours=7)
QUIET = timedelta(minutes=15)
LONGEST = timedelta(hours=6)  # an attack that never pauses is reported in parts
SLACK = timedelta(minutes=1)  # alert times are cut to the second
MAX_REQUESTS = 20000  # read per visit
MAX_ROWS = 100  # printed in the PDF
PER_TURN = 5
RETRY = 3600
RENDER_SECONDS = 90
SCHEMA = """
CREATE TABLE IF NOT EXISTS attack_reports (
 id serial PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now(),
 source_ip text NOT NULL, attack_type text NOT NULL, severity text NOT NULL,
 started_at timestamptz NOT NULL, ended_at timestamptz NOT NULL,
 verdict text NOT NULL, summary jsonb NOT NULL,
 incident_ids jsonb NOT NULL, decision_ids jsonb NOT NULL,
 pdf bytea NOT NULL, sha256 text NOT NULL,
 UNIQUE (source_ip, started_at)
);
CREATE INDEX IF NOT EXISTS attack_reports_started ON attack_reports(started_at DESC);
CREATE INDEX IF NOT EXISTS incidents_gateway_alerts ON incidents(created_at) WHERE source='crowdsec';
"""
SEEN = "COALESCE(event_observed_at, created_at)"
WAITING_SQL = """
SELECT id, alert_id, source_ip, COALESCE(event_observed_at, created_at) AS seen FROM incidents i
 WHERE source = 'crowdsec' AND created_at > now() - interval '7 days'
   AND kind IN ('crowdsec', 'waf') AND source_ip <> ''
   AND analysis->>'attack_type' = ANY(%(types)s)
   AND (analysis->>'confidence')::real >= %(confidence)s
   AND NOT EXISTS (SELECT 1 FROM attack_reports r WHERE r.source_ip = i.source_ip
        AND COALESCE(i.event_observed_at, i.created_at) BETWEEN r.started_at - interval '1 minute' AND r.ended_at + interval '1 minute')
 ORDER BY seen, id LIMIT 200
"""

TYPES = {
    "SQL Injection Attempt": "พยายามแทรกคำสั่งฐานข้อมูล (SQL Injection)",
    "Cross-Site Scripting Attempt": "พยายามฝังสคริปต์ในหน้าเว็บ (XSS)",
    "Path Traversal / Local File Inclusion": "พยายามอ่านไฟล์ภายในเครื่องผ่านเว็บ",
    "Sensitive File Probe": "ค้นหาไฟล์ลับบนเว็บ",
    "Web Attack (anomaly scoring)": "ส่งคำขอโจมตีเว็บ",
    "Remote Code Execution Attempt": "พยายามสั่งรันโค้ดบนเซิร์ฟเวอร์",
    "Brute Force Attempt": "สุ่มรหัสผ่าน",
}
ACTIONS = {"temporary_ip_block": "บล็อก IP", "rate_limit": "จำกัดความเร็ว"}
SEVERITY = {"critical": "วิกฤต (Critical)", "high": "สูง (High)", "medium": "ปานกลาง (Medium)", "low": "ต่ำ (Low)"}
# What a request looks like when an answer of 200 needs a person to look at it.
RISKY = re.compile(
    r"/\.(?!well-known/)|\.\.[/\\]|\.(bak|old|orig|save|swp|sql|sqlite|db|zip|tar|t?gz|7z|rar|pem|key|p12|pfx|log)(\?|$)"
    r"|(config|credential|secret|passw|backup|dump|phpinfo|wp-admin|phpmyadmin|actuator|/etc/|/proc/|cgi-bin|/@(vite|id|fs)/|\(x\()"
    r"|(union\s.*select|sleep\(|<script|javascript:|\$\{|jndi:|;\s*(cat|ls|id|wget|curl)\b|cmd=|exec\()",
    re.I,
)
WANTED = [
    (r"/\.env|credential|secret|passw|\.npmrc|\.aws|\.pem|\.key", "รหัสผ่านหรือ key"),
    (r"/\.git|/\.svn", "โค้ดต้นฉบับ"),
    (r"\.(bak|old|zip|tar|t?gz|7z|rar|sql|sqlite|db)(\?|$)|backup|dump", "ไฟล์สำรองหรือฐานข้อมูล"),
    (r"config|settings|\.ya?ml|env\.js", "ค่าตั้งของแอป"),
    (r"\.\.[/\\]|/etc/|/proc/|\(x\(|/@(vite|id|fs)/", "อ่านไฟล์หรือรันโค้ดผ่านช่องโหว่"),
    (r"union\s.*select|sleep\(|<script|jndi:|cmd=|exec\(", "ส่งคำสั่งโจมตี"),
    (r"admin|login|wp-", "หน้าผู้ดูแลหรือหน้าล็อกอิน"),
    (r"robots\.txt|sitemap|openapi|swagger|manifest|llms\.txt|well-known", "โครงสร้างของเว็บ"),
]


# ---------------------------------------------------------------- pure parts


def visits(times: list[datetime]) -> list[tuple[int, int]]:
    """Split sorted times into visits, as (first, last) positions."""
    out: list[tuple[int, int]] = []
    start = 0
    for i in range(1, len(times) + 1):
        if i == len(times) or times[i] - times[i - 1] > QUIET or times[i] - times[start] > LONGEST:
            out.append((start, i - 1))
            start = i
    return [v for v in out if times]


def visit_of(times: list[datetime], seen: datetime) -> tuple[int, int] | None:
    for first, last in visits(times):
        if times[first] - SLACK <= seen <= times[last] + SLACK:
            return first, last
    return None


def eligible(ip: str, policy: dict) -> bool:
    """An outside address that is not ours. Test ranges (203.0.113.0/24) are not global."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return False
    except ValueError:
        return False
    ours = [*(policy.get("own_infrastructure") or []), *(policy.get("protected_ranges") or [])]
    return not _ip_in_ranges(ip, ours)


def github_push(rows: list[dict]) -> bool:
    return bool(rows) and all(
        r["path"].startswith("/webhooks/source/github/") and (r["agent"] or "").startswith("GitHub-Hookshot/")
        for r in rows
    )


def risky(row: dict) -> bool:
    if not 200 <= row["status"] < 300:
        return False
    return row["method"] not in ("GET", "HEAD", "OPTIONS") or bool(RISKY.search(unquote_plus(row["path"])))


def wanted(path: str) -> str:
    text = unquote_plus(path)
    return next((label for pattern, label in WANTED if re.search(pattern, text, re.I)), "หน้าแรก" if text == "/" else "-")


def seconds(duration) -> float:
    """CrowdSec writes "29m45s" or "23h59m1.5s"."""
    units = {"h": 3600, "m": 60, "s": 1}
    return sum(float(n) * units[u] for n, u in re.findall(r"([\d.]+)(h|m|s)(?![a-z])", str(duration or "")))


def th(at: datetime, spec: str = "%H:%M:%S") -> str:
    return (at.astimezone(UTC) + TH).strftime(spec)


MONTHS = "ม.ค. ก.พ. มี.ค. เม.ย. พ.ค. มิ.ย. ก.ค. ส.ค. ก.ย. ต.ค. พ.ย. ธ.ค.".split()


def day(at: datetime) -> str:
    local = at.astimezone(UTC) + TH
    return f"{local.day} {MONTHS[local.month - 1]} {local.year}"


def span(length: timedelta) -> str:
    s = length.total_seconds()
    if s < 60:
        return f"{s:.1f} วินาที"
    if s < 3600:
        return f"{int(s // 60)}:{int(s % 60):02d} นาที"
    return f"{int(s // 3600)} ชม. {int(s % 3600 // 60)} นาที"


def app_name(route: str) -> str:
    if "fallback" in route:
        return "ไม่ตรงกับแอปใด gateway ตอบเอง"
    if route.startswith("aes-dashboard-public"):
        return "หน้าแรกสาธารณะ"
    return re.sub(r"^aes-|@file$", "", route) or "ไม่ทราบ"


def ban(incident: dict) -> dict | None:
    """The block CrowdSec itself set with this alert."""
    raw = (incident["event"] or {}).get("event") or {}
    left = max((seconds(d.get("duration")) for d in raw.get("decisions") or [] if d.get("type") == "ban"), default=0)
    if not left:
        return None
    try:
        at = datetime.fromisoformat(str(raw["created_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        at = incident["created_at"]
    ends = incident["created_at"] + timedelta(seconds=left)  # the time left was read when we stored it
    return {"at": at, "ends": ends, "minutes": max(1, round((ends - at).total_seconds() / 60))}


def facts(ip: str, incidents: list[dict], rows: list[dict], decisions: list[dict], extra: dict) -> dict:
    """Everything the report says, worked out from stored records."""
    best = max(incidents, key=lambda i: float(i["analysis"].get("confidence") or 0))
    opened = [r for r in rows if 200 <= r["status"] < 300]
    bad = [r for r in opened if risky(r)]
    bans = [b for b in map(ban, incidents) if b]
    first_ban = min(bans, key=lambda b: b["at"]) if bans else None
    source = next((s for i in incidents if (s := ((i["event"] or {}).get("event") or {}).get("source"))), {})
    levels = ["low", "medium", "high", "critical"]
    return {
        "ip": ip,
        "attack_type": best["analysis"].get("attack_type") or "",
        "title": TYPES.get(best["analysis"].get("attack_type"), best["analysis"].get("attack_type") or "การโจมตีเว็บ"),
        "severity": max((i["severity"] for i in incidents), key=lambda s: levels.index(s) if s in levels else 0),
        "started": rows[0]["at"] if rows else min(i["seen"] for i in incidents),
        "ended": rows[-1]["at"] if rows else max(i["seen"] for i in incidents),
        "requests": len(rows),
        "opened": len(opened),
        "risky": len(bad),
        "blocked": sum(r["status"] == 403 for r in rows),
        "missing": sum(r["status"] == 404 for r in rows),
        "verdict": "unknown" if not rows else "check" if bad else "public" if opened else "clean",
        "ban": first_ban,
        "ban_ends": max(b["ends"] for b in bans) if bans else None,
        "after_ban": sum(r["at"] > first_ban["at"] and r["status"] != 403 for r in rows) if first_ban else 0,
        "best": best,
        "source": source or {},
        "incidents": incidents,
        "decisions": decisions,
        **extra,
    }


def verdict_text(f: dict) -> tuple[str, str]:
    if f["verdict"] == "check":
        return (
            f"ต้องตรวจสอบ: มี {f['risky']} คำขอน่าสงสัยที่เปิดได้",
            "คำขอเหล่านี้มีลักษณะเป็นไฟล์ลับหรือคำสั่งโจมตี และเว็บตอบว่าสำเร็จ ยังไม่ได้แปลว่าข้อมูลรั่ว แต่ต้องมีคนเปิดดู",
        )
    if f["verdict"] == "public":
        return (
            "ไม่พบว่าผู้โจมตีได้ไฟล์ลับ",
            f"มี {f['opened']} คำขอที่เปิดได้ แต่ไม่มีรายการใดเข้าลักษณะไฟล์ลับหรือคำสั่งโจมตี",
        )
    if f["verdict"] == "clean":
        return "ไม่มีคำขอใดของผู้โจมตีที่สำเร็จ", "ทุกคำขอถูกปฏิเสธ ไม่พบไฟล์ หรือไม่ได้เนื้อหากลับไป"
    return "สรุปผลไม่ได้ เพราะไม่มี log คำขอ", "พบการแจ้งเตือน แต่ไม่มีรายการคำขอเก็บไว้ให้ตรวจว่าเปิดไฟล์ใดได้"


def decision_line(d: dict) -> str:
    what = f"#{d['id']} {ACTIONS.get(d['action'], d['action'])} {max(1, round(d['duration_seconds'] / 60))} นาที"
    who = "ระบบสั่งเอง" if d["decided_by"] == AUTO_LABEL else "ผู้ดูแลอนุมัติ"
    if d["status"] in ("executed", "reverted") and d["executed_at"]:
        return f"{what}: {who} เวลา {th(d['executed_at'])} น." + (" แล้วยกเลิกก่อนครบเวลา" if d["status"] == "reverted" else "")
    if d["status"] == "rejected" and d["policy_verdict"] == "deny":
        return f"{what}: policy ไม่อนุญาต"
    return f"{what}: " + {
        "pending_approval": "รอผู้ดูแลตัดสินใจ", "rejected": "ผู้ดูแลปฏิเสธ", "failed": "สั่งแล้วไม่สำเร็จ",
        "expired": "หมดอายุโดยไม่มีคนตัดสินใจ",
    }.get(d["status"], d["status"])


def timeline(f: dict) -> list[tuple[datetime, str, str]]:
    items = []
    if f["requests"]:
        items += [(f["started"], "a", "คำขอแรก"), (f["ended"], "a", f"คำขอสุดท้าย รวม {f['requests']:,} คำขอ")]
    if f["ban"]:
        items += [(f["ban"]["at"], "d", f"CrowdSec สั่งแบน {f['ban']['minutes']} นาที"), (f["ban_ends"], "e", "การแบนของ CrowdSec หมดอายุ")]
    first = min(f["incidents"], key=lambda i: i["created_at"])
    items.append((first["created_at"], "d", "ระบบบันทึกเป็นเหตุการณ์ และส่งเข้าคิว AI"))
    if done := [i["analyzed_at"] for i in f["incidents"] if i["analyzed_at"]]:
        items.append((min(done), "d", "AI วิเคราะห์เสร็จ"))
    for d in f["decisions"]:
        if d["executed_at"] and d["status"] in ("executed", "reverted"):
            who = "ระบบสั่งเอง" if d["decided_by"] == AUTO_LABEL else "ผู้ดูแลอนุมัติ"
            items.append((d["executed_at"], "d", f"{who}: {ACTIONS.get(d['action'], d['action'])} {round(d['duration_seconds'] / 60)} นาที"))
            if d["status"] == "executed":
                items.append((d["executed_at"] + timedelta(seconds=d["duration_seconds"]), "e", f"{ACTIONS.get(d['action'], d['action'])} หมดอายุ"))
    return sorted(items, key=lambda x: x[0])


def notes(f: dict) -> list[str]:
    out = []
    if f["after_ban"]:
        out.append(f"หลัง CrowdSec สั่งแบน ยังมีอีก {f['after_ban']:,} คำขอผ่านเข้ามาก่อนที่การแบนจะมีผลที่ gateway")
    ran = [d["executed_at"] for d in f["decisions"] if d["executed_at"] and d["decided_by"] == AUTO_LABEL]
    if f["requests"] and ran and min(ran) > f["ended"]:
        out.append("คำสั่งที่ระบบสั่งเองเริ่มหลังผู้โจมตีหยุดไปแล้ว จึงเป็นการกันการกลับมา ไม่ใช่สิ่งที่หยุดการโจมตีรอบนี้")
    if f["known_hits"]:
        out.append(f"IP นี้เปิดเว็บของเราสำเร็จ {f['known_hits']:,} ครั้งใน 7 วัน อาจเป็นผู้ใช้จริงที่ถูกเข้าใจผิด")
    if f["requests"] >= MAX_REQUESTS:
        out.append(f"คำขอมีมากเกินที่อ่านได้ในครั้งเดียว ตัวเลขนับเฉพาะ {MAX_REQUESTS:,} คำขอแรก")
    return out


CSS = """
@page{size:A4;margin:16mm 16mm 18mm;@bottom-center{content:"AIEdgeGuard · " counter(page) " / " counter(pages);font:8pt P;color:#526372}}
*{box-sizing:border-box}body{font:10pt/1.6 P,sans-serif;color:#13202b;margin:0}h1{font-size:21pt;line-height:1.3;margin:0 0 4px}
h2{font-size:14pt;margin:16px 0 4px;break-after:avoid}p{margin:4px 0 8px}.sub{color:#526372}code{font-size:9pt;font-family:P;overflow-wrap:anywhere}
.box{background:#0d3b52;color:#fff;border-radius:6px;padding:11px 16px;margin:14px 0}.box.check{background:#8a2318}.box.unknown{background:#5b4a13}.box b{font-size:13pt}
.nums{width:100%;margin:10px 0;table-layout:fixed}.nums td{border:0;border-top:3px solid #0d3b52;padding:5px 8px 0 0;line-height:1.35}.nums b{display:block;font-size:17pt}
table{width:100%;border-collapse:collapse}td,th{text-align:left;vertical-align:top;padding:4px 8px 4px 0;border-bottom:1px solid #d9e0e5}tr{break-inside:avoid}b,th,h1,h2{font-weight:600}
.kv th{width:29%}.t td{border:0;padding:1.5px 10px 1.5px 0}.t td:first-child{width:128px;font-weight:600}.dot{display:inline-block;width:8px;height:8px;border-radius:8px;margin-right:8px}
.a{background:#b3261e}.d{background:#0a7a55}.e{background:#8b99a5}.req{table-layout:fixed}.req td{font-size:9pt;padding:2.5px 8px 2.5px 0}.ok td{background:#fff3d6}.bad td{background:#fbdcd8}
.warn{border:1px solid #d79a1e;background:#fff8e8;border-radius:6px;padding:8px 14px;margin:10px 0;break-inside:avoid}li{margin:3px 0}ul{margin:4px 0;padding-left:20px}
"""


def build(f: dict, rows: list[dict], now: datetime) -> str:
    """The report as HTML. Every value goes through `e`: paths and agents are attacker text."""
    e = lambda value, limit=400: html.escape(str(value if value is not None else "")[:limit])  # noqa: E731
    table = lambda pairs: "<table class=kv>" + "".join(f"<tr><th>{a}</th><td>{b}</td></tr>" for a, b in pairs) + "</table>"  # noqa: E731
    fonts = "".join(
        f"@font-face{{font-family:P;font-weight:{w};src:url(font:mission-font-{n}.ttf)}}" for w, n in ((400, 3), (500, 4), (600, 5))
    )
    head, body = verdict_text(f)
    long = f["ended"] - f["started"] > timedelta(hours=1)
    clock = "%H:%M:%S"
    same_day = lambda at: th(at, clock) if day(at) == day(f["started"]) else f"{day(at)} {th(at, clock)}"  # noqa: E731
    src, best = f["source"], f["best"]["analysis"]
    agents = Counter(r["agent"] or "ไม่ระบุ" for r in rows).most_common(3)
    sites = Counter((r["host"], app_name(r["router"])) for r in rows)
    nums = [
        (f"{f['requests']:,}", "คำขอทั้งหมด"), (span(f["ended"] - f["started"]), "จากคำขอแรกถึงสุดท้าย"),
        (f"{f['missing']:,}", "ไม่พบไฟล์ (404)"), (f"{f['blocked']:,}", "gateway ปฏิเสธ (403)"), (f"{f['opened']:,}", "เปิดได้ (2xx)"),
    ]
    shown = rows
    if len(rows) > MAX_ROWS:  # answers that need a look first, then the start of the visit
        keep = sorted(range(len(rows)), key=lambda i: (not risky(rows[i]), not 200 <= rows[i]["status"] < 300, i))[:MAX_ROWS]
        shown = [rows[i] for i in sorted(keep)]
    lines = "".join(
        f'<tr class="{"bad" if risky(r) else "ok" if 200 <= r["status"] < 300 else ""}"><td>{same_day(r["at"])}</td>'
        f"<td>{e(r['method'], 10)}</td><td><code>{e(r['path'], 100)}</code></td><td>{wanted(r['path'])}</td><td><b>{r['status']}</b></td></tr>"
        for r in shown
    )
    listed = "".join(f"{e(m['cidr'])} ({e(m['sblid'])}) " for m in f["reputation"])
    attacker = [
        ("IP ต้นทาง", f"<code>{e(f['ip'])}</code>"),
        ("เจ้าของเครือข่าย", f"{e(src.get('as_name') or 'ไม่ทราบ')}" + (f" (AS{e(src['as_number'])})" if src.get("as_number") else "")),
        ("ประเทศตามฐานข้อมูล", f"{e(src.get('cn') or 'ไม่ทราบ')} หมายถึงที่ตั้งของเครือข่าย ไม่ได้บอกว่าผู้โจมตีอยู่ที่นั่นจริง"),
        ("บัญชีเครือข่ายอันตราย", f"อยู่ใน Spamhaus DROP: {listed}" if listed else "ไม่พบใน Spamhaus DROP ซึ่งไม่ได้แปลว่าปลอดภัย"),
        ("โปรแกรมที่อ้างว่าใช้", "<br>".join(f"{e(a, 180)}" for a, _ in agents) + " (ปลอมชื่อได้)" if rows else "ไม่มี log"),
        ("ประวัติในระบบเรา", f"เคยมีการแจ้งเตือนจาก IP นี้มาก่อน {f['earlier']:,} รายการ" if f["earlier"] else "ไม่เคยมีการแจ้งเตือนจาก IP นี้มาก่อนในข้อมูลที่เก็บไว้"),
        ("ระดับความรุนแรง", e(SEVERITY.get(f["severity"], f["severity"])) + (f" · MITRE ATT&amp;CK {e(best['mitre_id'], 20)}" if best.get("mitre_id") else "")),
    ]
    rules = sorted({str(((i["event"] or {}).get("event") or {}).get("scenario") or i["reason"]).strip(" ,") for i in f["incidents"]})
    response = [
        ("กฎที่จับได้", "<br>".join(e(r, 160) for r in rules)),
        ("CrowdSec", f"แบน IP {f['ban']['minutes']} นาที" if f["ban"] else "ไม่ได้แบนจากการแจ้งเตือนนี้"),
        ("AI", f"{e(best.get('attack_type'), 120)} ความมั่นใจ {round(float(best.get('confidence') or 0) * 100)}%"),
        ("คำสั่งป้องกัน", "<br>".join(e(decision_line(d)) for d in f["decisions"]) or "ไม่มีคำสั่งเพิ่มเติม"),
    ]
    todo = {
        "check": "<li><b>ทำก่อน:</b> เปิดดูคำขอแถวสีแดงว่าเว็บตอบอะไรกลับไป ถ้าเป็นไฟล์ลับจริง ให้ปิดไฟล์นั้นและเปลี่ยนรหัสผ่านหรือ key ที่อยู่ในไฟล์</li>",
        "unknown": "<li><b>ทำก่อน:</b> ตรวจ log ของแอปที่ถูกโจมตีเอง เพราะ gateway ไม่มีรายการคำขอเก็บไว้</li>",
    }.get(f["verdict"], "<li>ไม่ต้องทำอะไรทันทีจากเหตุการณ์นี้</li>")
    if any(d["status"] == "pending_approval" for d in f["decisions"]):
        todo += "<li>มีคำสั่งที่รอการตัดสินใจ เปิดดูได้ที่ Defense Workspace แท็บ Approvals</li>"
    if listed:
        todo += "<li>เครือข่ายนี้อยู่ใน Spamhaus DROP พิจารณาบล็อกทั้งช่วงได้</li>"
    advice = "".join(f"<li>{e(x, 300)}</li>" for x in (best.get("remediation_th") or [])[:5] if isinstance(x, str))
    warn = "".join(f"<li>{e(n)}</li>" for n in notes(f))
    return f"""<!doctype html><html lang="th"><head><meta charset="utf-8"><title>รายงานการโจมตี {day(f['started'])} {th(f['started'], '%H:%M')} น.</title><style>{fonts}{CSS}</style></head><body>
<h1>รายงานการโจมตี: {e(f['title'], 120)}</h1><p class="sub">{day(f['started'])} เวลา {th(f['started'], '%H:%M')} น. (เวลาไทย) · จาก {e(f['ip'])}</p>
<div class="box {f['verdict']}"><b>{head}</b><br>{body}</div>
<table class="nums"><tr>{''.join(f'<td><b>{a}</b>{b}</td>' for a, b in nums)}</tr></table>
<h2>เว็บที่ถูกเข้าถึง</h2>{table([(f'<code>{e(h, 120)}</code>', f'{e(a)} · {n:,} คำขอ') for (h, a), n in sites.most_common(8)]) if rows else '<p>ไม่มี log คำขอ</p>'}
<h2>ผู้โจมตี</h2>{table(attacker)}
<h2>ลำดับเหตุการณ์</h2><p class="sub"><i class="dot a"></i>ผู้โจมตี &nbsp; <i class="dot d"></i>ระบบของเราและผู้ดูแล &nbsp; <i class="dot e"></i>หมดอายุ</p>
<table class="t">{''.join(f'<tr><td>{same_day(at)}</td><td><i class="dot {c}"></i>{e(x)}</td></tr>' for at, c, x in timeline(f))}</table>
<h2>ระบบตอบโต้อย่างไร</h2>{table(response)}
{f'<div class="warn"><b>ข้อที่ควรเข้าใจให้ตรง</b><ul>{warn}</ul></div>' if warn else ''}
<h2>ข้อแนะนำ</h2><ul>{todo}<li>ถ้า IP นี้สแกนซ้ำภายใน 7 วัน CrowdSec จะแบน 24 ชั่วโมงแทน 30 นาที</li></ul>
<h2>ความเห็นของ AI</h2><p class="sub">AI เขียนส่วนนี้จากการแจ้งเตือน อาจคลาดเคลื่อนได้ ให้ยึดตัวเลขในส่วนอื่นเป็นหลัก</p><p>{e(best.get('reasoning_th') or best.get('reasoning') or '-', 1500)}</p>{f'<ul>{advice}</ul>' if advice else ''}
<h2>คำขอของผู้โจมตี</h2>{f'<p>แถวสีแดงเปิดได้และน่าสงสัย แถวสีเหลืองเปิดได้{f" · แสดง {MAX_ROWS} จาก {len(rows):,} คำขอ" if len(rows) > MAX_ROWS else ""}</p><table class="req"><colgroup><col style="width:{"24%" if long else "13%"}"><col style="width:9%"><col><col style="width:25%"><col style="width:7%"></colgroup><tr><th>เวลา</th><th>วิธี</th><th>ไฟล์ที่ขอ</th><th>สิ่งที่น่าจะต้องการ</th><th>ผล</th></tr>{lines}</table>' if rows else '<p>ไม่มี log คำขอ</p>'}
<h2>ที่มาและข้อจำกัดของข้อมูล</h2><p>ระบบสร้างรายงานนี้อัตโนมัติเมื่อ {day(now)} เวลา {th(now, '%H:%M')} น. จาก access log ของ gateway การแจ้งเตือน {e(', '.join(i['alert_id'] for i in f['incidents'][:8]))} และคำสั่งในฐานข้อมูล สถานะคำสั่งเป็นของเวลานั้น รายงานยืนยันเฉพาะสิ่งที่ผ่าน gateway และระบุตัวผู้โจมตีไม่ได้ "สิ่งที่น่าจะต้องการ" ตีความจากชื่อไฟล์</p></body></html>"""


def summary(f: dict) -> dict:
    """What the Reports page shows before the PDF is opened."""
    head, body = verdict_text(f)
    actions = [f"CrowdSec แบน {f['ban']['minutes']} นาที"] if f["ban"] else []
    actions += [f"{ACTIONS.get(d['action'], d['action'])} {round(d['duration_seconds'] / 60)} นาที"
                for d in f["decisions"] if d["status"] in ("executed", "reverted")]
    return {
        "title": f["title"], "headline": head, "detail": body, "requests": f["requests"], "opened": f["opened"],
        "blocked": f["blocked"], "missing": f["missing"], "risky": f["risky"], "actions": actions,
        "network": f["source"].get("as_name") or "", "country": f["source"].get("cn") or "",
    }


# ---------------------------------------------------------------- work


async def init_schema() -> None:
    async with await db._connect() as conn:
        await conn.execute(SCHEMA)
        await conn.commit()


async def render(page: str) -> bytes:
    child = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "app.report_pdf",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        out, err = await asyncio.wait_for(child.communicate(page.encode("utf-8", "replace")), RENDER_SECONDS)
    except (TimeoutError, asyncio.CancelledError):
        child.kill()
        await child.wait()
        raise
    if child.returncode or not out.startswith(b"%PDF-"):
        raise RuntimeError("PDF failed: " + err.decode("utf-8", "replace")[-400:])
    return out


async def _rows(sql: str, args: dict) -> list[dict]:
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(sql, args)
        return await cur.fetchall()


async def waiting(policy: dict) -> list[dict]:
    allow = policy.get("allowlist") or {}
    rows = await _rows(WAITING_SQL, {"types": allow.get("attack_types") or [], "confidence": allow.get("min_confidence") or 0.6})
    return [r for r in rows if eligible(r["source_ip"], policy)]


async def requests_near(ip: str, seen: datetime) -> list[dict]:
    """Requests around the alert, leaving out those an earlier report has."""
    return await _rows(
        """SELECT observed_at AS at, method, left(path, 2000) AS path, status, host, router,
                  left(raw->>'request_User-Agent', 300) AS agent
             FROM gateway_requests
            WHERE source_ip = %(ip)s AND observed_at BETWEEN %(low)s AND %(high)s
              AND observed_at > COALESCE((SELECT max(ended_at) FROM attack_reports
                                           WHERE source_ip = %(ip)s AND ended_at < %(seen)s), '-infinity')
            ORDER BY observed_at, id LIMIT %(limit)s""",
        {"ip": ip, "seen": seen, "low": seen - LONGEST, "high": seen + LONGEST, "limit": MAX_REQUESTS},
    )


async def write(item: dict, policy: dict, now: datetime) -> int | None:
    """Write the report of the visit this alert belongs to; None while it is not over."""
    ip, seen = item["source_ip"], item["seen"]
    rows = await requests_near(ip, seen)
    part = visit_of([r["at"] for r in rows], seen)
    full = len(rows) == MAX_REQUESTS
    rows = rows[part[0] : part[1] + 1] if part else []
    start, end = (rows[0]["at"], rows[-1]["at"]) if rows else (seen, seen)
    if now - end <= QUIET and not (full or end - start > LONGEST - QUIET):
        return None
    if github_push(rows):
        return None
    allow = policy.get("allowlist") or {}
    incidents = await _rows(
        f"""SELECT id, alert_id, created_at, analyzed_at, {SEEN} AS seen, severity, reason, event, analysis FROM incidents
             WHERE source = 'crowdsec' AND kind IN ('crowdsec', 'waf') AND source_ip = %(ip)s
               AND created_at > %(low)s - interval '1 hour' AND {SEEN} BETWEEN %(low)s AND %(high)s
               AND analysis->>'attack_type' = ANY(%(types)s) ORDER BY id LIMIT 50""",
        {"ip": ip, "low": start - SLACK, "high": end + SLACK, "types": allow.get("attack_types") or []},
    )
    decisions = await _rows(
        """SELECT id, created_at, executed_at, action, duration_seconds, status, decided_by, policy_verdict FROM decisions
            WHERE incident_alert_id = ANY(%(ids)s) AND action = ANY(%(actions)s) ORDER BY id LIMIT 20""",
        {"ids": [i["alert_id"] for i in incidents], "actions": list(ACTIONS)},
    )
    earlier = await _rows(
        "SELECT count(*) AS n FROM incidents WHERE source = 'crowdsec' AND source_ip = %(ip)s AND kind IN ('crowdsec', 'waf') AND created_at < %(at)s",
        {"ip": ip, "at": incidents[0]["created_at"]},
    )
    guard = policy.get("auto_guard") or {}
    hits = await db.count_known_user_hits(ip, int(guard.get("known_user_window_days") or 7))
    f = facts(ip, incidents, rows, decisions, {
        "earlier": earlier[0]["n"],
        "known_hits": hits if hits >= int(guard.get("known_user_min_hits") or 20) else 0,
        "reputation": (await knowledge.ip_lookup(ip))["matches"],
    })
    pdf = await render(build(f, rows, now))
    async with await db._connect() as conn:
        cur = await conn.execute(
            """INSERT INTO attack_reports (source_ip, attack_type, severity, started_at, ended_at, verdict, summary,
                                           incident_ids, decision_ids, pdf, sha256)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id""",
            (ip, f["attack_type"], f["severity"], start, end, f["verdict"], Jsonb(summary(f)),
             Jsonb([i["id"] for i in incidents]), Jsonb([d["id"] for d in decisions]), pdf, hashlib.sha256(pdf).hexdigest()),
        )
        row = await cur.fetchone()
        await conn.commit()
    return row[0] if row else None


_retry: dict[int, float] = {}  # incident id -> do not try again before


async def turn(now: datetime | None = None) -> int:
    """Write the reports that are due. Returns how many were written."""
    now = now or datetime.now(UTC)
    policy = load_policy()
    items = [i for i in await waiting(policy) if _retry.get(i["id"], 0) < time.monotonic()]
    if not items:
        return 0
    # Many addresses at once must not fill the disk or the CPU. The rest wait for the next day.
    today = (await _rows("SELECT count(*) AS n FROM attack_reports WHERE created_at > now() - interval '24 hours'", {}))[0]["n"]
    room = min(PER_TURN, settings.reports_daily_limit - today)
    done, seen_ips = 0, set()
    for item in items:
        if done >= room:
            break
        if item["source_ip"] in seen_ips:
            continue  # one per address and turn: the alerts of a visit share a report
        seen_ips.add(item["source_ip"])
        try:
            if await write(item, policy, now):
                done += 1
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 -- one bad report must not stop the others
            _retry[item["id"]] = time.monotonic() + RETRY
            sys.stderr.write(f"[reports] {item['alert_id']} failed (retry in 1 h): {type(exc).__name__}: {exc}\n")
    return done


async def run() -> None:
    while True:
        try:
            if written := await turn():
                sys.stderr.write(f"[reports] wrote {written}\n")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 -- the next turn starts over
            sys.stderr.write(f"[reports] failed (will retry): {type(exc).__name__}: {exc}\n")
        await asyncio.sleep(60)


# ---------------------------------------------------------------- API
# Login needed: a report names our hosts and says how we defend, and the page is
# public through the Funnel.


@router.get("")
async def list_reports(
    response: Response, q: str = Query("", max_length=80),
    _who=Depends(identity.require("analyst")),
) -> dict:
    """Newest visit first. `q` matches the address, the title or a day such as 2026-12-30."""
    response.headers["Cache-Control"] = "no-store"
    # The page shows Buddhist years (2569); the database has 2026.
    q = re.sub(r"\b2[56]\d\d\b", lambda m: str(int(m[0]) - 543), q.strip())
    like = "%" + re.sub(r"([\\%_])", r"\\\1", q) + "%"
    match = """(%(q)s = '%%' OR source_ip ILIKE %(q)s OR attack_type ILIKE %(q)s OR summary->>'title' ILIKE %(q)s
               OR to_char(started_at AT TIME ZONE 'Asia/Bangkok', 'YYYY-MM-DD DD/MM/YYYY') ILIKE %(q)s)"""
    args = {"q": like if q else "%"}
    rows = await _rows(
        f"""SELECT id, created_at, source_ip, attack_type, severity, started_at, ended_at, verdict, summary, length(pdf) AS bytes
              FROM attack_reports WHERE {match} ORDER BY started_at DESC, id DESC LIMIT 200""", args)
    total = (await _rows(f"SELECT count(*) AS n FROM attack_reports WHERE {match}", args))[0]["n"]
    return {"items": rows, "total": total, "enabled": settings.reports_enabled}


@router.get("/{report_id}/pdf")
async def report_pdf(report_id: int, download: bool = False, _who=Depends(identity.require("analyst"))) -> Response:
    rows = await _rows("SELECT started_at, pdf FROM attack_reports WHERE id = %(id)s", {"id": report_id})
    if not rows:
        raise HTTPException(404, "report not found")
    name = f"attack-{th(rows[0]['started_at'], '%Y-%m-%d-%H%M')}-{report_id}.pdf"
    return Response(bytes(rows[0]["pdf"]), media_type="application/pdf", headers={
        "Content-Disposition": f'{"attachment" if download else "inline"}; filename="{name}"',
        "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff",
    })
