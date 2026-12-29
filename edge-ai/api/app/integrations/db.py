"""PostgreSQL access (async psycopg3, fresh connection per operation).

Traffic volume is low (security events), so per-op connections keep the code
simple and robust; a pool can be added if volume ever justifies it.

Schema (Phase 4): incidents holds one row per CrowdSec alert.
- alert_id unique  -> dedupe across watcher restarts (INSERT ... ON CONFLICT)
- analysis jsonb   -> filled by the worker after the Analysis Agent runs
- (pgvector)       -> phase 9 will add an embedding column; extension enabled now
"""

import json
import sys
from datetime import UTC, datetime

import psycopg

from app.config import settings
from app.event_time import extract as extract_event_time

SCHEMA = """
CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE IF NOT EXISTS incidents (
    id          serial PRIMARY KEY,
    alert_id    text UNIQUE NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    source      text NOT NULL,
    kind        text NOT NULL,
    severity    text NOT NULL DEFAULT 'medium',
    reason      text NOT NULL DEFAULT '',
    source_ip   text NOT NULL DEFAULT '',
    event       jsonb NOT NULL,
    analysis    jsonb,
    analyzed_at timestamptz
);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS campaign_id integer;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS event_observed_at timestamptz;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS event_time_field text NOT NULL DEFAULT '';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS event_time_state text NOT NULL DEFAULT 'not_indexed';
CREATE INDEX IF NOT EXISTS incidents_effective_time ON incidents(COALESCE(event_observed_at,created_at));
CREATE INDEX IF NOT EXISTS incidents_time_pending ON incidents(id) WHERE event_time_state='not_indexed';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS queued_at timestamptz;
-- Alert Flow live dots look up incidents the AI finished since the last poll.
CREATE INDEX IF NOT EXISTS incidents_analyzed_at ON incidents(analyzed_at);
CREATE TABLE IF NOT EXISTS campaigns (
    id            serial PRIMARY KEY,
    title         text NOT NULL,
    source_ip     text NOT NULL DEFAULT '',
    attack_type   text NOT NULL DEFAULT '',
    severity      text NOT NULL DEFAULT 'medium',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    incident_count int NOT NULL DEFAULT 0,
    incident_ids  jsonb NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS decisions (
    id               serial PRIMARY KEY,
    created_at       timestamptz NOT NULL DEFAULT now(),
    incident_alert_id text NOT NULL DEFAULT '',
    campaign_id      integer,
    action           text NOT NULL,
    target           text NOT NULL DEFAULT '',
    duration_seconds int NOT NULL DEFAULT 0,
    proposed_by      text NOT NULL DEFAULT 'analysis-agent',
    confidence       real NOT NULL DEFAULT 0,
    severity         text NOT NULL DEFAULT 'medium',
    policy_verdict   text NOT NULL,
    policy_reason    text NOT NULL DEFAULT '',
    policy_checks    jsonb NOT NULL DEFAULT '[]',
    status           text NOT NULL,
    executed_at      timestamptz,
    result           text NOT NULL DEFAULT ''
);
-- Who decided (app/identity.py auth labels). Two-person actions (host
-- isolation) need approvals from required_approvals DIFFERENT named users.
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS required_approvals int NOT NULL DEFAULT 1;
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS approvals jsonb NOT NULL DEFAULT '[]';
ALTER TABLE decisions ADD COLUMN IF NOT EXISTS decided_by text NOT NULL DEFAULT '';
-- Asked every few seconds by the background loops and the open pages. Without these,
-- each question reads a whole table, and takes longer with every stored alert.
CREATE INDEX IF NOT EXISTS decisions_status ON decisions(status);
CREATE INDEX IF NOT EXISTS decisions_enforced ON decisions(target, action, executed_at)
    WHERE status IN ('executed', 'reverted');
CREATE INDEX IF NOT EXISTS incidents_waiting ON incidents(id) WHERE analysis IS NULL;
CREATE INDEX IF NOT EXISTS incidents_skipped ON incidents(analyzed_at)
    WHERE analysis->'execution_provenance'->>'execution' = 'skipped_daily_limit';
CREATE TABLE IF NOT EXISTS attacks (
    id                serial PRIMARY KEY,
    created_at        timestamptz NOT NULL DEFAULT now(),
    target_host       text NOT NULL,
    attacker_ip       text NOT NULL DEFAULT '',
    plan              jsonb NOT NULL,
    results           jsonb NOT NULL,
    techniques_total  int NOT NULL DEFAULT 0,
    techniques_detected int NOT NULL DEFAULT 0,
    new_alerts        int NOT NULL DEFAULT 0
);
"""


async def init_schema() -> None:
    async with await _connect() as conn:
        await conn.execute(SCHEMA)
        # embedding dimension comes from the loaded embedding model
        await conn.execute(
            f"ALTER TABLE incidents ADD COLUMN IF NOT EXISTS "
            f"embedding vector({settings.embedding_dim})"
        )
        await conn.commit()


async def list_unembedded(limit: int = 10) -> list[dict]:
    """Analyzed incidents that have no embedding yet."""
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT alert_id, kind, severity, reason, source_ip,
                   analysis->>'attack_type' AS attack_type,
                   analysis->>'reasoning'   AS reasoning
              FROM incidents
             WHERE analysis IS NOT NULL AND embedding IS NULL
             ORDER BY id DESC LIMIT %s
            """,
            (min(limit, 100),),
        )
        rows = await cur.fetchall()
    cols = [
        "alert_id",
        "kind",
        "severity",
        "reason",
        "source_ip",
        "attack_type",
        "reasoning",
    ]
    return [dict(zip(cols, r)) for r in rows]


async def set_embedding(alert_id: str, embedding: list[float]) -> None:
    async with await _connect() as conn:
        await conn.execute(
            "UPDATE incidents SET embedding = %s::vector WHERE alert_id = %s",
            ("[" + ",".join(f"{x:.7f}" for x in embedding) + "]", alert_id),
        )
        await conn.commit()


async def search_similar(
    embedding: list[float], k: int = 3, exclude_alert_id: str | None = None
) -> list[dict]:
    """Compatibility entry point: only current reviewed true-positive memory."""
    from app import reviews

    return await reviews.search_memory(embedding, k, exclude_alert_id)


async def embedding_stats() -> dict:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT count(*) FILTER (WHERE embedding IS NOT NULL) AS embedded,
                   count(*) FILTER (WHERE analysis IS NOT NULL)  AS analyzed
              FROM incidents
            """
        )
        row = await cur.fetchone()
    # Keep legacy vectors intact, while reporting the actual retrieval-eligible memory.
    from app import reviews

    reviewed = await reviews.stats()
    return {
        "embedded": reviewed["memory_ready"],
        "analyzed": row[1],
        "legacy_embedded": row[0],
        "reviewed": reviewed["reviewed"],
        "eligible": reviewed["eligible"],
        "pending": reviewed["eligible"] - reviewed["memory_ready"],
        "memory_policy": reviewed["memory_policy"],
    }


async def _connect() -> psycopg.AsyncConnection:
    return await psycopg.AsyncConnection.connect(
        settings.database_url, connect_timeout=10, autocommit=False
    )


async def insert_incident(alert: dict) -> int | None:
    """Insert one normalized alert. Returns row id if NEW, None if duplicate."""
    alert_id = alert["alert_id"]
    observed, time_field, time_state = extract_event_time(
        alert["source"], alert, datetime.now(UTC)
    )
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            INSERT INTO incidents (alert_id, source, kind, severity, reason, source_ip, event,event_observed_at,event_time_field,event_time_state)
            VALUES (%s, %s, %s, %s, %s, %s, %s,%s,%s,%s)
            ON CONFLICT (alert_id) DO NOTHING
            RETURNING id
            """,
            (
                alert_id,
                alert["source"],
                alert["kind"],
                alert["severity"],
                alert["reason"],
                alert["source_ip"],
                json.dumps(alert, ensure_ascii=False),
                observed,
                time_field,
                time_state,
            ),
        )
        row = await cur.fetchone()
        await conn.commit()
        return row[0] if row else None


async def known_exploited(cves: list[str]) -> list[str]:
    """Which of these CVEs are in the active CISA KEV catalog."""
    async with await _connect() as conn:
        cur = await conn.execute(
            "SELECT cve FROM known_vulnerabilities WHERE active AND cve = ANY(%s) ORDER BY cve",
            (cves,),
        )
        return [row[0] for row in await cur.fetchall()]


async def set_analysis(alert_id: str, analysis: dict, force: bool = False) -> bool:
    """Store the Analysis Agent result.

    force=False: only fill empty analyses (first write wins).
    force=True:  overwrite (used for deterministic fallback corrections).
    Returns False if nothing was updated (e.g. already analyzed).
    """
    cond = "TRUE" if force else "analysis IS NULL"
    async with await _connect() as conn:
        cur = await conn.execute(
            f"""
            UPDATE incidents
               SET analysis = %s, analyzed_at = now()
             WHERE alert_id = %s AND {cond}
            RETURNING id
            """,
            (json.dumps(analysis, ensure_ascii=False), alert_id),
        )
        row = await cur.fetchone()
        await conn.commit()
        return row is not None


async def list_unqueued(limit: int = 100) -> list[dict]:
    """Durable outbox: recover inserts whose Redis publish did not succeed."""
    async with await _connect() as conn:
        cur = await conn.execute(
            "SELECT alert_id FROM incidents WHERE analysis IS NULL AND queued_at IS NULL "
            "ORDER BY id LIMIT %s",
            (limit,),
        )
        return [{"event_id": row[0]} for row in await cur.fetchall()]


async def requeue_skipped(sources: list[str]) -> int:
    """Give findings skipped by an earlier day's LLM limit another turn."""
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            UPDATE incidents SET analysis = NULL, analyzed_at = NULL, queued_at = NULL
             WHERE source = ANY(%s) AND created_at > now() - interval '7 days'
               AND analysis->'execution_provenance'->>'execution' = 'skipped_daily_limit'
               AND analyzed_at < date_trunc('day', now(), 'UTC')
            """,
            (sources,),
        )
        await conn.commit()
        return cur.rowcount


# A queued incident whose stream entry is gone (Redis data lost) is never analyzed:
# the outbox only publishes rows with queued_at NULL. A daily provider quota can hold
# a live entry for up to a day, so only rows queued longer than this are looked at.
LOST_AFTER = "36 hours"
REANALYZE_WITHIN = "7 days"  # same horizon as requeue_skipped; older ones are not worth a call


async def recover_lost_queue(limit: int = 100) -> tuple[int, int]:
    """Re-publish recent lost rows; mark older ones skipped. Returns (requeued, skipped).

    A re-published row that was not lost only makes a duplicate stream entry,
    which the worker acks without a call once the first copy is analyzed.
    """
    async with await _connect() as conn:
        cur = await conn.execute(
            f"""
            UPDATE incidents SET queued_at = NULL
             WHERE id IN (SELECT id FROM incidents
                           WHERE analysis IS NULL
                             AND queued_at < now() - interval '{LOST_AFTER}'
                             AND created_at > now() - interval '{REANALYZE_WITHIN}'
                           ORDER BY id LIMIT %s)
            """,
            (limit,),
        )
        requeued = cur.rowcount
        cur = await conn.execute(
            f"""
            UPDATE incidents
               SET analysis = jsonb_build_object(
                     'attack_type', 'analysis_skipped',
                     'severity', severity,
                     'confidence', 0.0,
                     'reasoning', 'Lost from the analysis queue and older than {REANALYZE_WITHIN}; not analyzed. The alert evidence is kept.',
                     'needs_human_review', true,
                     'recommended_action', jsonb_build_object(
                       'action_type', 'none', 'duration_seconds', 0, 'target', ''),
                     'execution_provenance', jsonb_build_object(
                       'execution', 'lost_from_queue',
                       'queued_at', queued_at,
                       'recorded_at', now())),
                   analyzed_at = now()
             WHERE analysis IS NULL
               AND queued_at < now() - interval '{LOST_AFTER}'
               AND created_at <= now() - interval '{REANALYZE_WITHIN}'
            """
        )
        skipped = cur.rowcount
        await conn.commit()
        return requeued, skipped


async def mark_queued(alert_id: str) -> None:
    async with await _connect() as conn:
        await conn.execute(
            "UPDATE incidents SET queued_at = now() WHERE alert_id = %s", (alert_id,)
        )
        await conn.commit()


async def get_incident(alert_id: str) -> dict | None:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT alert_id, created_at, source, kind, severity, reason,
                   source_ip, event, analysis, analyzed_at
              FROM incidents WHERE alert_id = %s
            """,
            (alert_id,),
        )
        row = await cur.fetchone()
    if not row:
        return None
    cols = [
        "alert_id",
        "created_at",
        "source",
        "kind",
        "severity",
        "reason",
        "source_ip",
        "event",
        "analysis",
        "analyzed_at",
    ]
    return dict(zip(cols, row))


async def list_incidents(limit: int = 50) -> list[dict]:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT id, alert_id, created_at, source_ip, kind, severity, reason,
                   source, event->'event'->'agent'->>'name' AS endpoint,
                   analysis->>'attack_type' AS attack_type,
                   (analysis IS NOT NULL) AS analyzed
              FROM incidents ORDER BY id DESC LIMIT %s
            """,
            (min(limit, 200),),
        )
        rows = await cur.fetchall()
    cols = [
        "id",
        "alert_id",
        "created_at",
        "source_ip",
        "kind",
        "severity",
        "reason",
        "source",
        "endpoint",
        "attack_type",
        "analyzed",
    ]
    return [dict(zip(cols, r)) for r in rows]


async def db_ok() -> bool:
    try:
        async with await _connect() as conn:
            await conn.execute("SELECT 1")
        return True
    except Exception:  # noqa: BLE001 — health check must not raise
        print(f"[db] health check failed: {sys.exc_info()[1]}", file=sys.stderr)
        return False


# ------------------------------------------------------------ campaigns


async def list_unclustered_analyzed() -> list[dict]:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT alert_id, source_ip, severity, reason,
                   analysis->>'attack_type' AS attack_type
              FROM incidents
             WHERE analysis IS NOT NULL AND campaign_id IS NULL
             ORDER BY id DESC LIMIT 200
            """
        )
        rows = await cur.fetchall()
    cols = ["alert_id", "source_ip", "severity", "reason", "attack_type"]
    return [dict(zip(cols, r)) for r in rows]


async def find_open_campaign(source_ip: str, attack_type: str) -> int | None:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT id FROM campaigns
             WHERE source_ip = %s AND attack_type = %s
               AND last_seen > now() - interval '24 hours'
             ORDER BY id DESC LIMIT 1
            """,
            (source_ip, attack_type),
        )
        row = await cur.fetchone()
    return row[0] if row else None


async def create_campaign(
    source_ip: str, attack_type: str, severity: str, incident_ids: list[str]
) -> int:
    title = f"{attack_type} from {source_ip} — {len(incident_ids)} incident(s)"
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            INSERT INTO campaigns (title, source_ip, attack_type, severity,
                                   incident_count, incident_ids)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                title,
                source_ip,
                attack_type,
                severity,
                len(incident_ids),
                json.dumps(incident_ids),
            ),
        )
        row = await cur.fetchone()
        await conn.execute(
            "UPDATE incidents SET campaign_id = %s WHERE alert_id = ANY(%s)",
            (row[0], incident_ids),
        )
        await conn.commit()
        return row[0]


async def add_incidents_to_campaign(campaign_id: int, alert_ids: list[str]) -> None:
    async with await _connect() as conn:
        await conn.execute(
            """
            UPDATE incidents SET campaign_id = %s
             WHERE alert_id = ANY(%s)
            """,
            (campaign_id, alert_ids),
        )
        await conn.execute(
            """
            UPDATE campaigns
               SET incident_count = incident_count + %s,
                   incident_ids = incident_ids || %s,
                   last_seen = now()
             WHERE id = %s
            """,
            (len(alert_ids), json.dumps(alert_ids), campaign_id),
        )
        await conn.commit()


async def list_campaigns(limit: int = 50) -> list[dict]:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT id, title, source_ip, attack_type, severity, first_seen,
                   last_seen, incident_count
              FROM campaigns ORDER BY last_seen DESC LIMIT %s
            """,
            (min(limit, 200),),
        )
        rows = await cur.fetchall()
    cols = [
        "id",
        "title",
        "source_ip",
        "attack_type",
        "severity",
        "first_seen",
        "last_seen",
        "incident_count",
    ]
    return [dict(zip(cols, r)) for r in rows]


# ------------------------------------------------------------ decisions


async def create_decision(
    incident_alert_id: str,
    action: str,
    target: str,
    duration_seconds: int,
    confidence: float,
    severity: str,
    policy_verdict: str,
    policy_reason: str,
    policy_checks: list,
    status: str,
    proposed_by: str = "analysis-agent",
    required_approvals: int = 1,
    approvals: list | None = None,
) -> int:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            INSERT INTO decisions (incident_alert_id, action, target,
                duration_seconds, confidence, severity, policy_verdict,
                policy_reason, policy_checks, status, proposed_by,
                required_approvals, approvals)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                incident_alert_id,
                action,
                target,
                duration_seconds,
                confidence,
                severity,
                policy_verdict,
                policy_reason,
                json.dumps(policy_checks),
                status,
                proposed_by,
                max(1, int(required_approvals)),
                json.dumps(approvals or []),
            ),
        )
        row = await cur.fetchone()
        await conn.commit()
        return row[0]


async def add_approval(decision_id: int, approval: dict, expected_status: str) -> bool:
    """Append one approval if this user has not approved this decision yet.

    Atomic (single UPDATE): two concurrent approvals by the same user, or an
    approval racing a status change, cannot both land.
    """
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            UPDATE decisions SET approvals = approvals || %s::jsonb
             WHERE id = %s AND status = %s
               AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(approvals) a
                                WHERE a->>'user_id' = %s)
            RETURNING id
            """,
            (json.dumps([approval]), decision_id, expected_status, approval["user_id"]),
        )
        row = await cur.fetchone()
        await conn.commit()
        return row is not None


async def set_decided_by(decision_id: int, label: str) -> None:
    async with await _connect() as conn:
        await conn.execute(
            "UPDATE decisions SET decided_by = %s WHERE id = %s", (label[:200], decision_id)
        )
        await conn.commit()


async def list_decisions(limit: int = 50) -> list[dict]:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT id, created_at, incident_alert_id, action, target,
                   duration_seconds, confidence, severity, policy_verdict,
                   policy_reason, status, executed_at, result,
                   proposed_by, required_approvals, approvals, decided_by
              FROM decisions ORDER BY id DESC LIMIT %s
            """,
            (min(limit, 200),),
        )
        rows = await cur.fetchall()
    cols = [
        "id",
        "created_at",
        "incident_alert_id",
        "action",
        "target",
        "duration_seconds",
        "confidence",
        "severity",
        "policy_verdict",
        "policy_reason",
        "status",
        "executed_at",
        "result",
        "proposed_by",
        "required_approvals",
        "approvals",
        "decided_by",
    ]
    return [dict(zip(cols, r)) for r in rows]


async def get_decision(decision_id: int) -> dict | None:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT id, created_at, incident_alert_id, action, target,
                   duration_seconds, confidence, severity, policy_verdict,
                   policy_reason, policy_checks, status, executed_at, result,
                   proposed_by, required_approvals, approvals, decided_by
              FROM decisions WHERE id = %s
            """,
            (decision_id,),
        )
        row = await cur.fetchone()
    if not row:
        return None
    cols = [
        "id",
        "created_at",
        "incident_alert_id",
        "action",
        "target",
        "duration_seconds",
        "confidence",
        "severity",
        "policy_verdict",
        "policy_reason",
        "policy_checks",
        "status",
        "executed_at",
        "result",
        "proposed_by",
        "required_approvals",
        "approvals",
        "decided_by",
    ]
    return dict(zip(cols, row))


async def update_decision_status(
    decision_id: int, status: str, result: str = "", expected_status: str | None = None
) -> bool:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            UPDATE decisions
               SET status = %s,
                   executed_at = CASE WHEN %s IN ('executed') THEN now()
                                      ELSE executed_at END,
                   result = %s
             WHERE id = %s AND (%s::text IS NULL OR status = %s)
            RETURNING id
            """,
            (status, status, result, decision_id, expected_status, expected_status),
        )
        row = await cur.fetchone()
        await conn.commit()
        return row is not None


async def count_recent_blocks(
    target: str, window_seconds: int, action: str = "temporary_ip_block"
) -> int:
    """Enforced actions (default: blocks) for one target inside the cooldown
    window (repeat guard).

    Only decisions that were actually enforced count: a proposal that was
    rejected or failed did not ban or throttle anything, so it must not start
    a cooldown.
    """
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT count(*) FROM decisions
             WHERE target = %s
               AND action = %s
               AND status IN ('executed', 'reverted')
               AND executed_at > now() - make_interval(secs => %s)
            """,
            (target, action, max(0, int(window_seconds))),
        )
        row = await cur.fetchone()
    return int(row[0]) if row else 0


async def count_known_user_hits(ip: str, days: int) -> int:
    """Successful (2xx/3xx) requests this IP made through the gateway: a real
    user of our apps, not a scanner hitting paths that do not exist."""
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT count(*) FROM gateway_requests
             WHERE source_ip = %s AND status BETWEEN 200 AND 399
               AND observed_at > now() - make_interval(days => %s)
            """,
            (ip, max(1, int(days))),
        )
        row = await cur.fetchone()
    return int(row[0]) if row else 0


async def list_analyzed_without_decision(hours: int | None = None) -> list[dict]:
    """The newest 50 analyses without a decision; with hours, only analyses that recent.

    Looking through the whole history takes seconds of CPU. The ids are found
    first, so the large analysis and event values are read only for the result.
    """
    recent = "analyzed_at > now() - make_interval(hours => %s)"
    async with await _connect() as conn:
        cur = await conn.execute(
            f"""
            WITH candidates AS MATERIALIZED (
                SELECT id, alert_id FROM incidents
                 WHERE analyzed_at IS NOT NULL AND {recent if hours else 'TRUE'}
            ), undecided AS MATERIALIZED (
                SELECT c.id FROM candidates c
                 WHERE NOT EXISTS (
                       SELECT 1 FROM decisions d
                        WHERE d.incident_alert_id = c.alert_id)
                 ORDER BY c.id DESC LIMIT 50
            )
            SELECT i.alert_id, i.source_ip, i.severity, i.reason, i.analysis,
                   coalesce(i.event->'event'->'source'->>'cn', '') AS country
              FROM incidents i JOIN undecided USING (id)
             WHERE i.analysis IS NOT NULL
             ORDER BY i.id DESC
            """,
            (hours,) if hours else (),
        )
        rows = await cur.fetchall()
    cols = ["alert_id", "source_ip", "severity", "reason", "analysis", "country"]
    out = []
    for r in rows:
        d = dict(zip(cols, r))
        # psycopg returns jsonb as parsed dicts already; be defensive
        if isinstance(d["analysis"], str):
            d["analysis"] = json.loads(d["analysis"])
        out.append(d)
    return out


# ------------------------------------------------------------ attacks


async def insert_attack(run: dict) -> int:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            INSERT INTO attacks (target_host, attacker_ip, plan, results,
                                 techniques_total, techniques_detected, new_alerts)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                run["target_host"],
                run["attacker_ip"],
                json.dumps(run["plan"], ensure_ascii=False),
                json.dumps(run["results"], ensure_ascii=False),
                run["techniques_total"],
                run["techniques_detected"],
                run["new_alerts"],
            ),
        )
        row = await cur.fetchone()
        await conn.commit()
        return row[0]


async def list_attacks(limit: int = 20) -> list[dict]:
    async with await _connect() as conn:
        cur = await conn.execute(
            """
            SELECT id, created_at, target_host, attacker_ip, techniques_total,
                   techniques_detected, new_alerts
              FROM attacks ORDER BY id DESC LIMIT %s
            """,
            (min(limit, 100),),
        )
        rows = await cur.fetchall()
    cols = [
        "id",
        "created_at",
        "target_host",
        "attacker_ip",
        "techniques_total",
        "techniques_detected",
        "new_alerts",
    ]
    return [dict(zip(cols, r)) for r in rows]


async def get_attack(attack_id: int) -> dict | None:
    async with await _connect() as conn:
        cur = await conn.execute("SELECT * FROM attacks WHERE id = %s", (attack_id,))
        row = await cur.fetchone()
        if not row:
            return None
        cols = [d[0] for d in cur.description]
    return dict(zip(cols, row))
