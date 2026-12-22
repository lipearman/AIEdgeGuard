"""Watcher — polls CrowdSec LAPI for new alerts and ingests them.

Flow: LAPI /v1/alerts (latest 100) -> dedupe (DB, alert_id UNIQUE)
      -> new ones: INSERT incident + XADD to Redis stream `edge:events`
      -> the worker consumes the stream and runs the Analysis Agent.

Notes:
- dedup survives restarts because alert_id is UNIQUE in PostgreSQL, so we
  simply re-read the latest alerts each poll instead of relying on `since`
  (the `since` query param returns HTTP 500 on CrowdSec v1.8.2)
"""

import asyncio
import json
import sys
import time

import redis.asyncio as aioredis

from app.config import settings
from app.integrations import crowdsec_client, db
from app.tool_findings import KINDS

STREAM = "edge:events"
AUTO_COPY_EVERY = 300  # seconds between automatic representative copies


async def publish_pending(r) -> int:
    """Publish persisted events; a crash may duplicate a delivery, never lose it."""
    await db.requeue_skipped(list(KINDS))
    requeued, skipped = await db.recover_lost_queue()
    if requeued or skipped:
        sys.stderr.write(f"[watcher] lost from queue: requeued {requeued}, marked skipped {skipped}\n")
    rows = await db.list_unqueued()
    for payload in rows:
        await r.xadd(STREAM, {"json": json.dumps(payload)})
        await db.mark_queued(payload["event_id"])
    return len(rows)


def _normalize(alert: dict) -> dict:
    """Map a LAPI alert into our incident shape.

    LAPI v1.8 JSON field notes (verified against a live response):
    - 'message'/'scenario' carry what `cscli alerts list` shows as "reason"
      (the JSON 'reason' key is null)
    - 'source' is a single object (not a list)
    - 'meta' is a list of {key,value}
    """
    source = alert.get("source") or {}
    source_ip = str(source.get("ip") or source.get("value") or "")
    kind = str(alert.get("kind") or "unknown")
    severity = "high" if kind in ("waf", "ban") else "medium"
    reason = str(alert.get("message") or alert.get("scenario") or "")
    # LAPI ids are per-instance ints; the prefix avoids clashing with EVT-* and
    # with alerts of another CrowdSec instance restored into the same database.
    alert_id = f"{settings.crowdsec_alert_prefix}{alert.get('id')}"
    return {
        "alert_id": alert_id,
        "source": "crowdsec",
        "kind": kind,
        "severity": severity,
        "reason": reason,
        "source_ip": source_ip,
        "event": alert,  # raw alert preserved as evidence
    }


async def run() -> None:
    """Poll loop. Cancelled on app shutdown."""
    r = aioredis.from_url(
        settings.redis_url, socket_timeout=None, decode_responses=True
    )
    interval = max(10, settings.poll_interval_seconds)
    sys.stderr.write(f"[watcher] started, poll every {interval}s\n")
    while True:
        try:
            alerts = await crowdsec_client.list_alerts(limit=100)
            new_count = 0
            for alert in alerts:
                normalized = _normalize(alert)
                if await db.insert_incident(normalized) is not None:
                    new_count += 1
            if new_count:
                sys.stderr.write(
                    f"[watcher] ingested {new_count}/{len(alerts)} alerts\n"
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 — poller must survive errors
            sys.stderr.write(f"[watcher] poll failed: {exc}\n")
        try:
            await publish_pending(r)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 — leave the durable outbox for the next tick
            sys.stderr.write(f"[watcher] queue publish failed (will retry): {exc}\n")
        await auto_copy_due()
        await asyncio.sleep(interval)


_last_copy = 0.0


async def auto_copy_due(now=None) -> bool:
    """Every AUTO_COPY_EVERY seconds, copy representative analyses to incidents
    the AI did not finish. A failure waits for the next turn."""
    global _last_copy
    now = time.monotonic() if now is None else now
    if _last_copy and now - _last_copy < AUTO_COPY_EVERY:
        return False
    _last_copy = now
    try:
        from app import reanalyze_cli

        await reanalyze_cli.auto_copy()
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 -- the poller must survive
        sys.stderr.write(f"[watcher] auto copy failed (next turn retries): {exc}\n")
    return True
