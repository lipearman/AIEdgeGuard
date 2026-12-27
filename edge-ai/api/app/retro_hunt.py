"""When CISA adds a CVE to its exploited list, look for it in alerts we already have.

Two steps, both plain SQL and code, no AI:

1. `index_batch` notes which stored incident names which CVE. Small batches run in
   the background, because reading every raw alert takes minutes on this server.
2. `hunt` takes each catalog entry not checked before and searches that index. A
   match raises one incident per CVE for a person to read.

The first complete run is the baseline: entries already in the catalog are marked
checked without raising incidents. Their matches show in the Dashboard panel.

A mention means a sensor rule or a scan named the CVE. It does not prove an attack
worked, and "no mention" does not prove there was none: a sensor without a rule for
that CVE stays silent.
"""

import asyncio
import sys
import time

from fastapi import APIRouter
from psycopg.rows import dict_row

from app.agents.decision import _ip_in_ranges, load_policy
from app.config import settings
from app.integrations import db

router = APIRouter(prefix="/api/v1/intelligence", tags=["Intelligence"])
SOURCE = "kev"
SCANNERS = ("trivy", "nuclei", "semgrep")  # these describe our software, not an attacker
BATCH = 500
SCHEMA = """
CREATE TABLE IF NOT EXISTS cve_mentions (
 cve text NOT NULL, incident_id integer NOT NULL, PRIMARY KEY (cve, incident_id)
);
CREATE TABLE IF NOT EXISTS cve_mention_cursor (
 one boolean PRIMARY KEY DEFAULT true CHECK (one), last_id integer NOT NULL DEFAULT 0
);
INSERT INTO cve_mention_cursor DEFAULT VALUES ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS kev_hunts (
 cve text PRIMARY KEY, hunted_at timestamptz NOT NULL DEFAULT now(),
 baseline boolean NOT NULL, mentions integer NOT NULL
);
"""
# Suricata metadata writes CVE_2021_44228. An alert stuffed with ids by its sender
# counts for 20 at most. The one-minute gap leaves inserts still in progress, which
# may hold a lower id, for the next batch.
INDEX_SQL = """
WITH batch AS (
  SELECT id, source, event FROM incidents
   WHERE id > (SELECT last_id FROM cve_mention_cursor FOR UPDATE)
     AND created_at < now() - interval '1 minute'
   ORDER BY id LIMIT %(batch)s
), found AS (
  INSERT INTO cve_mentions (cve, incident_id)
  SELECT m.cve, b.id FROM batch b CROSS JOIN LATERAL (
    SELECT DISTINCT upper(replace(x[1], '_', '-')) AS cve
      FROM regexp_matches(b.event::text, '(CVE[-_][0-9]{4}[-_][0-9]{4,19})(?![0-9])', 'gi') x
     LIMIT 20) m
   WHERE b.source <> %(own)s
  ON CONFLICT DO NOTHING
), moved AS (
  UPDATE cve_mention_cursor SET last_id = (SELECT max(id) FROM batch)
   WHERE EXISTS (SELECT 1 FROM batch)
)
SELECT count(*) FROM batch
"""
MENTIONS_SQL = """
SELECT i.source, i.source_ip, count(*) AS n, min(i.created_at) AS first_seen,
       max(i.created_at) AS last_seen, max(i.id) AS incident_id,
       CASE WHEN i.source = ANY(%(scanners)s) THEN i.event->'event'->>'asset' ELSE '' END AS asset
  FROM cve_mentions m JOIN incidents i ON i.id = m.incident_id
 WHERE m.cve = %(cve)s GROUP BY 1, 2, 7
"""


async def init_schema():
    async with await db._connect() as conn:
        await conn.execute(SCHEMA)
        await conn.commit()


async def index_batch(batch: int = BATCH) -> int:
    """Index the next incidents; returns how many were read."""
    async with await db._connect() as conn:
        cur = await conn.execute(INDEX_SQL, {"batch": batch, "own": SOURCE})
        count = (await cur.fetchone())[0]
        await conn.commit()
        return count


def summarize(rows: list[dict]) -> dict:
    """Split mentions into our own software and traffic, and count who sent it."""
    protected = load_policy().get("protected_ranges") or []
    software = [r for r in rows if r["source"] in SCANNERS]
    traffic = [r for r in rows if r["source"] not in SCANNERS]
    outside = [r for r in traffic if r["source_ip"] and not _ip_in_ranges(r["source_ip"], protected)]
    return {
        "mentions": sum(r["n"] for r in rows),
        "software_assets": sorted({r["asset"] for r in software if r["asset"]})[:20],
        "alerts": sum(r["n"] for r in traffic),
        "alerts_from_outside": sum(r["n"] for r in outside),
        "outside_addresses": len({r["source_ip"] for r in outside}),
        "sources": sorted({r["source"] for r in rows}),
        "first_seen": min(r["first_seen"] for r in rows).isoformat(),
        "last_seen": max(r["last_seen"] for r in rows).isoformat(),
        "latest_incident_id": max(r["incident_id"] for r in rows),
    }


def incident_for(kev: dict, found: dict) -> tuple[dict, dict]:
    """The incident and its ready-made analysis. No attacker IP, so nothing can be
    blocked from it; asset names stay in the evidence, out of the reasoning text."""
    assets, alerts = len(found["software_assets"]), found["alerts"]
    severity = "high" if assets else "medium"
    en, th, todo, todo_th = [], [], [], []
    if assets:
        en.append(f"an earlier scan found it in {assets} of our assets")
        th.append(f"เคยสแกนพบในระบบของเรา {assets} รายการ")
        todo.append("Update the affected software listed in the evidence, or confirm it was already updated")
        todo_th.append("อัปเดตซอฟต์แวร์ที่ระบุในหลักฐาน หรือยืนยันว่าอัปเดตไปแล้ว")
    if alerts:
        en.append(
            f"{alerts} earlier alerts named it, {found['alerts_from_outside']} of them "
            f"from {found['outside_addresses']} outside addresses"
        )
        th.append(
            f"มี alert เก่าที่ระบุ CVE นี้ {alerts} ครั้ง เป็น IP ภายนอก "
            f"{found['alerts_from_outside']} ครั้งจาก {found['outside_addresses']} IP"
        )
        todo.append("Check whether the targeted app uses this product; if it does, review those requests and its logs")
        todo_th.append("ตรวจว่าแอปที่ถูกยิงใช้ผลิตภัณฑ์นี้หรือไม่ ถ้าใช้ ให้ตรวจคำขอเหล่านั้นและ log ของแอป")
    event = {
        "timestamp": found["last_seen"],
        "title": f"{kev['cve']} is now known to be exploited and is in our history",
        "evidence": {
            "tool": "Retro-hunt over stored alerts",
            "cves": [kev["cve"]],
            "vulnerability": kev["title"],
            "required_action": kev["required_action"][:500],
            "added_to_kev": str(kev["date_added"]),
            **found,
            "note": "A mention is not proof that an attack worked.",
        },
    }
    incident = {
        "alert_id": f"{SOURCE}-{kev['cve']}",
        "source": SOURCE,
        "kind": "retro_hunt",
        "severity": severity,
        "reason": f"{kev['cve']} added to CISA KEV · {kev['title']}"[:300],
        "source_ip": "",
        "event": event,
    }
    analysis = {
        "attack_type": "Known Exploited Vulnerability In History",
        "severity": severity,
        "confidence": 0.0,
        "reasoning": f"CISA now lists {kev['cve']} as exploited in the wild. In our history, "
        + "; ".join(en) + ". A mention does not prove an attack worked.",
        "reasoning_th": f"CISA เพิ่ม {kev['cve']} เข้ารายการช่องโหว่ที่ถูกใช้โจมตีจริง ค้นย้อนหลังแล้ว"
        + " และ".join(th) + " การถูกระบุถึงไม่ได้แปลว่าโจมตีสำเร็จ",
        "remediation": todo,
        "remediation_th": todo_th,
        "prompt_injection_suspected": False,
        "needs_human_review": True,
        "recommended_action": {"action_type": "none", "duration_seconds": 0, "target": ""},
        "execution_provenance": {"execution": "retro_hunt"},
        "source_citations": [],
    }
    return incident, analysis


async def hunt() -> list[str]:
    """Check catalog entries not checked before. Returns the CVEs that raised an incident."""
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute("SELECT EXISTS (SELECT 1 FROM kev_hunts) AS ready")
        if not (await cur.fetchone())["ready"]:
            await cur.execute(
                """INSERT INTO kev_hunts (cve, baseline, mentions)
                   SELECT k.cve, true, count(m.incident_id) FROM known_vulnerabilities k
                     LEFT JOIN cve_mentions m USING (cve) WHERE k.active GROUP BY k.cve"""
            )
            await conn.commit()
            if cur.rowcount:
                sys.stderr.write(f"[retro-hunt] baseline: {cur.rowcount} KEV entries checked\n")
            return []
        await cur.execute(
            """SELECT cve, title, required_action, date_added FROM known_vulnerabilities k
                WHERE active AND NOT EXISTS (SELECT 1 FROM kev_hunts h WHERE h.cve = k.cve)
                ORDER BY cve"""
        )
        new = await cur.fetchall()
    raised = []
    for kev in new:
        async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(MENTIONS_SQL, {"cve": kev["cve"], "scanners": list(SCANNERS)})
            rows = await cur.fetchall()
        mentions = 0
        if rows:
            found = summarize(rows)
            mentions = found["mentions"]
            incident, analysis = incident_for(kev, found)
            # Not marked as checked until both are stored: a crash repeats the hunt,
            # and the fixed alert_id keeps that from making a second incident.
            await db.insert_incident(incident)
            await db.set_analysis(incident["alert_id"], analysis)
            raised.append(kev["cve"])
        async with await db._connect() as conn:
            await conn.execute(
                "INSERT INTO kev_hunts (cve, baseline, mentions) VALUES (%s, false, %s) ON CONFLICT DO NOTHING",
                (kev["cve"], mentions),
            )
            await conn.commit()
    if new:
        sys.stderr.write(f"[retro-hunt] {len(new)} new KEV entries checked, found in history: {raised or 'none'}\n")
    return raised


@router.get("/retro-hunt")
async def report() -> dict:
    """Exploited CVEs that appear in our stored alerts, new catalog entries first."""
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            """SELECT (SELECT last_id FROM cve_mention_cursor) AS last_id,
                      (SELECT max(id) FROM incidents WHERE created_at < now() - interval '10 minutes') AS newest_id,
                      count(*) AS checked, count(*) FILTER (WHERE NOT baseline) AS checked_new,
                      count(*) FILTER (WHERE NOT baseline AND mentions > 0) AS found_new,
                      max(hunted_at) AS last_hunt FROM kev_hunts"""
        )
        state = await cur.fetchone()
        await cur.execute(
            """SELECT k.cve, k.title, k.vendor, k.product, k.date_added,
                      COALESCE(NOT h.baseline, false) AS new_entry, m.*
                 FROM (SELECT m.cve AS mentioned,
                              count(*) FILTER (WHERE i.source <> ALL(%(scanners)s)) AS alerts,
                              count(*) FILTER (WHERE i.source = ANY(%(scanners)s)) AS software_findings,
                              array_agg(DISTINCT i.source) AS sources,
                              min(i.created_at) AS first_seen, max(i.created_at) AS last_seen
                         FROM cve_mentions m JOIN incidents i ON i.id = m.incident_id
                        WHERE m.cve IN (SELECT cve FROM known_vulnerabilities WHERE active)
                        GROUP BY m.cve) m
                 JOIN known_vulnerabilities k ON k.cve = m.mentioned
                 LEFT JOIN kev_hunts h ON h.cve = k.cve
                ORDER BY new_entry DESC, (m.software_findings > 0) DESC, m.last_seen DESC""",
            {"scanners": list(SCANNERS)},
        )
        items = await cur.fetchall()
    newest = state.pop("newest_id") or 0
    last_id = state.pop("last_id") or 0
    return {
        **state,
        "enabled": settings.intelligence_enabled,
        "index_percent": 100 if last_id >= newest else int(100 * last_id / newest),
        "total": len(items),
        "items": items[:50],
        "scope": "A mention is not proof that an attack worked; no mention is not proof there was none.",
    }


async def run() -> None:
    while True:
        delay = 60
        started = time.monotonic()
        try:
            if await index_batch() == BATCH:
                # Still catching up: rest as long as the batch took, so other queries get the CPU.
                delay = max(1.0, time.monotonic() - started)
            else:
                await hunt()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 -- the next turn resumes from the cursor
            sys.stderr.write(f"[retro-hunt] failed (will retry): {type(exc).__name__}: {exc}\n")
        await asyncio.sleep(delay)
