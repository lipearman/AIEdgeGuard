"""Where alerts ended up: each incident counted once, at the furthest outcome it reached.

Read-only. Sources are the sensors that raised the incident; outcomes come from
the response request linked to it (if any), otherwise from the AI analysis state.
"""

from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Response

from app.integrations import db

router = APIRouter(prefix="/api/v1/alert-flow", tags=["Alert Flow"])
Window = Literal["24h", "7d", "all"]
WINDOWS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "all": None}

# Display order on the page. Each key is one place an incident can end up.
OUTCOMES = (
    "contained",       # a block or rate limit was carried out
    "needs_you",       # a request waits for a person's approval
    "declined",        # a person rejected the request
    "action_failed",   # approved, but carrying it out failed or is unknown
    "expired",         # request closed unanswered after it was no longer useful
    "policy_stopped",  # the policy refused what the AI proposed
    "no_action",       # the AI looked and proposed nothing
    "proposed_only",   # the AI proposed something but no request was recorded
    "ai_skipped",      # the AI did not finish (daily limit, timeout, bad answer)
    "queued",          # waiting for the AI
    "not_picked",      # never queued for the AI
)

FLOW_SQL = """
WITH inc AS (
    SELECT id, alert_id, source, created_at, analysis, queued_at
      FROM incidents
     WHERE %(start)s::timestamptz IS NULL OR created_at >= %(start)s
),
dec AS (
    SELECT DISTINCT ON (incident_alert_id) incident_alert_id, outcome
      FROM (
        SELECT incident_alert_id,
               CASE
                 WHEN status = 'executed' THEN 'contained'
                 WHEN status IN ('pending_approval','awaiting_second_approval','executing') THEN 'needs_you'
                 WHEN status IN ('failed','execution_unknown') THEN 'action_failed'
                 WHEN status = 'rejected' AND decided_by <> '' THEN 'declined'
                 WHEN status = 'expired' THEN 'expired'
                 ELSE 'policy_stopped'
               END AS outcome,
               CASE
                 WHEN status = 'executed' THEN 1
                 WHEN status IN ('pending_approval','awaiting_second_approval','executing') THEN 2
                 WHEN status IN ('failed','execution_unknown') THEN 3
                 WHEN status = 'rejected' AND decided_by <> '' THEN 4
                 WHEN status = 'expired' THEN 5
                 ELSE 6
               END AS rank
          FROM decisions
         WHERE action <> 'none'
           AND incident_alert_id IN (SELECT alert_id FROM inc)
      ) ranked
     ORDER BY incident_alert_id, rank
)
SELECT inc.source,
       COALESCE(dec.outcome, CASE
         WHEN inc.analysis IS NULL AND inc.queued_at IS NOT NULL THEN 'queued'
         WHEN inc.analysis IS NULL THEN 'not_picked'
         WHEN inc.analysis->'execution_provenance'->>'execution'
              IN ('skipped_daily_limit','timeout','invalid_answer','lost_from_queue') THEN 'ai_skipped'
         WHEN COALESCE(inc.analysis->'recommended_action'->>'action_type','none')
              IN ('none','') THEN 'no_action'
         ELSE 'proposed_only'
       END) AS outcome,
       count(*) AS n,
       min(inc.created_at) AS oldest
  FROM inc LEFT JOIN dec ON dec.incident_alert_id = inc.alert_id
 GROUP BY 1, 2
"""

EXTRAS_SQL = """
SELECT
  (SELECT count(*) FROM incident_reviews
     WHERE %(start)s::timestamptz IS NULL OR created_at >= %(start)s) AS reviews,
  (SELECT count(*) FROM campaigns
     WHERE %(start)s::timestamptz IS NULL OR last_seen >= %(start)s) AS campaigns,
  (SELECT count(*) FROM evidence_cases
     WHERE %(start)s::timestamptz IS NULL OR created_at >= %(start)s) AS cases,
  (SELECT count(*) FROM decisions
     WHERE status IN ('pending_approval','awaiting_second_approval')) AS open_requests,
  (SELECT min(created_at) FROM decisions
     WHERE status IN ('pending_approval','awaiting_second_approval')) AS oldest_request
"""


def shape(rows, extras, window, start, now):
    sources: dict[str, dict] = {}
    totals = {key: 0 for key in OUTCOMES}
    oldest = {}
    for source, outcome, count, first in rows:
        entry = sources.setdefault(source, {"source": source, "total": 0, "outcomes": {}})
        entry["total"] += count
        entry["outcomes"][outcome] = entry["outcomes"].get(outcome, 0) + count
        totals[outcome] = totals.get(outcome, 0) + count
        if first and (outcome not in oldest or first < oldest[outcome]):
            oldest[outcome] = first
    ordered = sorted(sources.values(), key=lambda s: (-s["total"], s["source"]))
    reviews, campaigns, cases, open_requests, oldest_request = extras
    return {
        "window": window,
        "start": start,
        "end": now,
        "total": sum(totals.values()),
        "outcomes": [
            {"key": key, "count": totals[key], "oldest": oldest.get(key)} for key in OUTCOMES
        ],
        "sources": ordered,
        "also": {
            "reviews": reviews,
            "campaigns": campaigns,
            "cases": cases,
            "open_requests": open_requests,
            "oldest_request": oldest_request,
        },
    }


@router.get("")
async def alert_flow(response: Response, window: Window = "24h"):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    now = datetime.now(UTC)
    span = WINDOWS[window]
    start = now - span if span else None
    async with await db._connect() as conn:
        await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        async with conn.cursor() as cur:
            await cur.execute(FLOW_SQL, {"start": start})
            rows = await cur.fetchall()
            await cur.execute(EXTRAS_SQL, {"start": start})
            extras = await cur.fetchone()
    return shape(rows, extras, window, start, now)
