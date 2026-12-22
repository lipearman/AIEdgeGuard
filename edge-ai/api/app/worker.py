"""Worker — consumes the `edge:events` Redis stream and runs the Analysis Agent.

- consumer group `workers` (created with id 0 so backlog is replayed)
- XACK only after the analysis is stored (crash-safe; replay skips analyzed)
- serial processing on purpose: the 9B/4B local model is the bottleneck and
  analysis must never run concurrent per event (VRAM + coherence)
"""

import asyncio
import json
import sys

import redis.asyncio as aioredis

from app import intelligence, knowledge
from app.agents import learning
from app.agents.decision import _ip_in_ranges, load_policy
from app.agents.analysis import analyze_event, provenance, provided_citations
from app.config import settings
from app.integrations import db
from app.tool_findings import KINDS
from app.integrations.openai_client import LLMBudgetExceeded, LLMConfigError, LLMCoolingDown

STREAM = "edge:events"
GROUP = "workers"
CONSUMER = "edge-ai-worker"


async def _ensure_group(r) -> None:
    try:
        await r.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
    except Exception as exc:  # BUSYGROUP = already exists — fine
        if "BUSYGROUP" not in str(exc):
            raise


async def _drain_pending(r, min_idle_time: int = 60_000) -> int:
    """Re-claim pending stream entries from previous runs (crash recovery).

    XREADGROUP '>' never returns entries already delivered to a consumer;
    XAUTOCLAIM with min_idle_time=0 takes them back so the backlog is processed.
    """
    claimed = 0
    cursor = "0-0"
    while True:
        resp = await r.xautoclaim(
            STREAM,
            GROUP,
            CONSUMER,
            min_idle_time=min_idle_time,
            start_id=cursor,
            count=10,
        )
        if not resp or len(resp) < 2:
            break
        cursor, messages = resp[0], resp[1]
        for msg_id, fields in messages:
            try:
                await _process(r, msg_id, fields)
            except LLMCoolingDown as exc:
                # Still pending; the rest would fail the same way. Try again next round.
                sys.stderr.write(f"[worker] drain paused: {exc}\n")
                return claimed
            except Exception as exc:  # noqa: BLE001
                sys.stderr.write(f"[worker] drain {msg_id} failed: {exc}\n")
            claimed += 1
        if cursor in ("0-0", b"0-0"):
            break
    return claimed


async def run() -> None:
    # socket_timeout=None so BLOCK reads may wait server-side without raising;
    # decode_responses=True so stream fields are str (not bytes) — fields.get("json")
    # silently returned None without it and every event was acked as "empty"
    r = aioredis.from_url(
        settings.redis_url, socket_timeout=None, decode_responses=True
    )
    while True:
        try:
            await _ensure_group(r)
            pending = await _drain_pending(r, min_idle_time=0)
            break
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 — Redis may still be starting
            sys.stderr.write(f"[worker] startup failed (will retry): {exc}\n")
            await asyncio.sleep(5)
    if pending:
        sys.stderr.write(
            f"[worker] drained {pending} pending events from previous run\n"
        )
    sys.stderr.write("[worker] started, analyzing stream events\n")
    last_retry = asyncio.get_running_loop().time()
    while True:
        try:
            now = asyncio.get_running_loop().time()
            if now - last_retry >= 60:
                await _drain_pending(r)
                last_retry = asyncio.get_running_loop().time()
            resp = await r.xreadgroup(
                GROUP, CONSUMER, {STREAM: ">"}, count=10, block=5000
            )
            for _stream, messages in resp or []:
                for msg_id, fields in messages:
                    try:
                        await _process(r, msg_id, fields)
                    except Exception as exc:  # noqa: BLE001 — one bad event must not kill the worker
                        sys.stderr.write(f"[worker] event {msg_id} failed: {exc}\n")
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 — read retry loop (incl. block timeouts)
            sys.stderr.write(f"[worker] read failed: {exc}\n")
            await asyncio.sleep(5)


def _compact_evidence(incident: dict) -> dict:
    """Build a small evidence dict for the LLM from the raw alert.

    WAF alerts carry full request dumps (events[]) that can be huge; feeding
    everything into the prompt wastes context and stalls small local models.
    The DB stores the normalized incident wrapper, so the engine payload is
    nested one level down ("event") — descend before picking fields.
    """
    raw = incident.get("event") or {}
    nested = raw.get("event")
    if isinstance(nested, dict):
        raw = nested
    evidence = {
        # Tool findings carry a title without the asset name, so it stays local.
        "alert_message": raw.get("title")
        if incident.get("source") in KINDS
        else incident.get("reason") or raw.get("message"),
        "scenario": raw.get("scenario"),
        "kind": incident.get("kind"),
        "source_ip": incident.get("source_ip"),
        "created_at": str(raw.get("created_at") or incident.get("created_at")),
        "meta": (raw.get("meta") or [])[:12],
        "events_sample": [
            {
                k: ev.get(k)
                for k in ("timestamp", "meta", "message")
                if ev.get(k) is not None
            }
            for ev in (raw.get("events") or [])[-3:]
        ],
        "decisions": [
            {k: d.get(k) for k in ("type", "value", "duration", "reason")}
            for d in (raw.get("decisions") or [])[:5]
        ],
    }
    # manual/test events (POST /api/v1/events) carry their own evidence dict
    if isinstance(raw.get("evidence"), dict):
        evidence["event_evidence"] = raw["evidence"]
    for key in (
        "alert",
        "src_ip",
        "dest_ip",
        "proto",
        "http",
        "agent",
        "rule",
        "syscheck",
        "data",
        "location",
    ):
        if key in raw:
            evidence[key] = raw[key]
    return evidence


def _fallback_analysis(reason: str, severity: str) -> dict:
    """Deterministic classification from the CRS/vpatch reason text.

    EdgeGuard principle: the AI assists, the deterministic core decides. When
    the LLM returns a degenerate (empty) analysis, this fallback keeps the
    incident usable — flagged for human review.
    """
    r = (reason or "").lower()
    if "sql_injection" in r or "sqli" in r:
        at, mitre = "SQL Injection Attempt", "T1190"
    elif "xss" in r:
        at, mitre = "Cross-Site Scripting Attempt", "T1059.007"
    elif "lfi" in r or "traversal" in r:
        at, mitre = "Path Traversal / Local File Inclusion", "T1083"
    elif "rce" in r:
        at, mitre = "Remote Code Execution Attempt", "T1059"
    else:
        at, mitre = "Web Attack (anomaly scoring)", "T1190"
    return {
        "attack_type": at,
        "severity": severity or "medium",
        "confidence": 0.6,
        "mitre_id": mitre,
        "reasoning": f"Deterministic fallback classification from rule reason: {reason[:120]}",
        "prompt_injection_suspected": False,
        "needs_human_review": True,
        "recommended_action": {
            "action_type": "none",
            "duration_seconds": 0,
            "target": "",
        },
    }


def _own_source(ip) -> bool:
    """True when the alert comes from one of our own machines (policy.yaml
    own_infrastructure). The policy refuses any block or rate limit on them,
    so asking the AI would spend a call on a proposal that can never run."""
    if not ip:
        return False
    try:
        return _ip_in_ranges(str(ip), load_policy().get("own_infrastructure") or [])
    except Exception as exc:  # noqa: BLE001 -- unreadable policy: let the AI look
        sys.stderr.write(f"[worker] own-infrastructure check failed: {type(exc).__name__}\n")
        return False


def _own_source_analysis(incident) -> dict:
    return {
        "attack_type": "own_infrastructure",
        "severity": incident.get("severity") or "medium",
        "confidence": 0.0,
        "reasoning": "Source is our own infrastructure (policy own_infrastructure); "
        "not sent to the AI because no block or rate limit could be approved. Evidence is kept",
        "reasoning_th": "ต้นทางเป็นเครื่องของเราเอง (own_infrastructure ใน policy) "
        "จึงไม่ส่งให้ AI เพราะสั่งบล็อกหรือหน่วงเครื่องนี้ไม่ได้อยู่แล้ว หลักฐานยังเก็บไว้ครบ",
        "prompt_injection_suspected": False,
        "needs_human_review": False,
        "recommended_action": {"action_type": "none", "duration_seconds": 0, "target": ""},
    }


async def _process(r, msg_id, fields) -> None:
    payload = json.loads(fields.get("json", "{}"))
    alert_id = payload.get("event_id", "")
    sys.stderr.write(f"[worker] processing {alert_id or msg_id}\n")
    if not alert_id:
        await r.xack(STREAM, GROUP, msg_id)
        return

    incident = await db.get_incident(alert_id)
    if incident is None:
        sys.stderr.write(
            f"[worker] {alert_id}: no incident row (manual event) — skip\n"
        )
        # manual/test events (not alert-backed) — nothing to analyze here
        await r.xack(STREAM, GROUP, msg_id)
        return
    if incident.get("analysis"):
        sys.stderr.write(f"[worker] {alert_id}: already analyzed — skip\n")
        await r.xack(STREAM, GROUP, msg_id)
        return

    event = {
        "source": incident.get("source"),
        "event_type": incident.get("kind"),
        "severity": incident.get("severity"),
        "source_ip": incident.get("source_ip"),
        "destination": "(from alert context)",
        "evidence": _compact_evidence(incident),
    }
    if _own_source(incident.get("source_ip")):
        analysis = _own_source_analysis(incident)
        analysis["execution_provenance"] = provenance(event, execution="skipped_own_infrastructure")
        analysis["source_citations"] = []
        analysis["reviewed_memory_sources"] = []
        analysis["memory_policy"] = "latest_true_positive_reviews_only"
        stored = await db.set_analysis(alert_id, analysis)
        await r.xack(STREAM, GROUP, msg_id)
        sys.stderr.write(f"[worker] {alert_id}: own infrastructure, AI skipped; stored={stored}\n")
        return
    try:
        enrichment = await intelligence.event_context(incident.get("event") or {})
        if enrichment:
            event["evidence"] = {"threat_intelligence": enrichment, **event["evidence"]}
    except Exception as exc:  # noqa: BLE001 — enrichment must not stop ingestion/analysis
        sys.stderr.write(f"[worker] KEV context unavailable: {type(exc).__name__}\n")
    try:
        references = await asyncio.wait_for(knowledge.event_context(incident), timeout=5.0)
        if references:
            event = {"reference_context": references, **event}
    except Exception as exc:  # noqa: BLE001 -- optional local enrichment never stops ingestion
        sys.stderr.write(f"[worker] source references unavailable: {type(exc).__name__}\n")
    memory_sources = []
    # Phase 9: latest reviewed true positives only; references are persisted with this analysis.
    if settings.learning_enabled:
        try:
            stext = f"kind: {incident.get('kind')}\nreason: {incident.get('reason')}"
            similar = await learning.similar_context(stext, exclude_alert_id=alert_id)
            if similar:
                memory_sources = [{"incident_id": s.get("incident_id"), "alert_id": s["alert_id"], "review_id": s.get("review_id"),
                                   "review_revision": s.get("review_revision")} for s in similar]
                event["evidence"]["similar_past_incidents"] = [
                    {
                        "alert_id": s["alert_id"],
                        "attack_type": s.get("attack_type"),
                        "similarity": round(float(s.get("similarity") or 0), 2),
                        "reason": str(s.get("reason") or "")[:80],
                        "review_id": s.get("review_id"),
                        "review_revision": s.get("review_revision"),
                        "review_verdict": s.get("review_verdict"),
                        "review_rationale": str(s.get("review_rationale") or "")[:400],
                    }
                    for s in similar
                ]
        except Exception as exc:  # noqa: BLE001 — context is best-effort
            sys.stderr.write(f"[worker] similar context failed: {exc}\n")
    force = False
    skipped = False
    try:
        result = await asyncio.wait_for(
            analyze_event(event, operator=False, tool_finding=incident.get("source") in KINDS),
            timeout=120.0,
        )
        analysis = result.model_dump()
        summary = f"{result.attack_type} ({result.severity}, conf {result.confidence})"
        sys.stderr.write(f"[worker] {alert_id}: llm done -> {summary}\n")
    except TimeoutError:
        analysis = {
            "attack_type": "analysis_timeout",
            "severity": incident.get("severity") or "medium",
            "confidence": 0.0,
            "reasoning": "Analysis Agent timed out; requeue manually or increase timeout",
            "needs_human_review": True,
            "recommended_action": {
                "action_type": "none",
                "duration_seconds": 0,
                "target": "",
            },
        }
        summary = "TIMEOUT"
        sys.stderr.write(f"[worker] {alert_id}: llm TIMEOUT\n")
    except LLMConfigError:
        raise  # nothing was sent; the event waits until the settings are fixed
    except (LLMBudgetExceeded, TypeError, ValueError) as exc:
        if not settings.external_llm:
            raise
        # Never retry here: each retry of an unusable answer is a paid call.
        skipped = isinstance(exc, LLMBudgetExceeded)
        analysis = {
            "attack_type": "analysis_skipped" if skipped else "analysis_failed",
            "severity": incident.get("severity") or "medium",
            "confidence": 0.0,
            "reasoning": "Daily external LLM limit reached; not analyzed. Requeue manually if needed"
            if skipped
            else "The external LLM returned an unusable answer; review manually",
            "needs_human_review": True,
            "recommended_action": {
                "action_type": "none",
                "duration_seconds": 0,
                "target": "",
            },
        }
        summary = "SKIPPED (daily limit)" if skipped else "INVALID ANSWER"

    if not analysis.get("attack_type"):
        # LLM returned a degenerate (empty) analysis — deterministic fallback
        analysis = _fallback_analysis(
            incident.get("reason") or "", incident.get("severity") or "medium"
        )
        force = True
        summary = f"[fallback] {summary}"

    execution = "timeout" if analysis.get("attack_type") == "analysis_timeout" else "skipped_daily_limit" if skipped else "invalid_answer" if analysis.get("attack_type") == "analysis_failed" else "deterministic_fallback" if force else "model"
    analysis.setdefault("execution_provenance", provenance(event, execution=execution))
    if execution != "model":
        analysis["execution_provenance"] = provenance(event, execution=execution)
    analysis["source_citations"] = provided_citations(event)
    analysis["reviewed_memory_sources"] = memory_sources
    analysis["memory_policy"] = "latest_true_positive_reviews_only"
    stored = await db.set_analysis(alert_id, analysis, force=force)
    await r.xack(STREAM, GROUP, msg_id)
    sys.stderr.write(f"[worker] {alert_id}: stored={stored} summary={summary}\n")
