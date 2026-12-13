"""Read-only Defense Arena page and telemetry counters."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Response
from fastapi.responses import FileResponse
from psycopg.rows import dict_row

from app import gateway_flow, live_feed, telemetry
from app.integrations import db

router = APIRouter(tags=["Defense Arena"])


@router.get("/defense-arena", include_in_schema=False)
async def page():
    return FileResponse(Path(__file__).parent / "static" / "defense-arena.html")


@router.get("/api/v1/gateway-flow/arena/summary")
async def summary(response: Response, window: str = "1h"):
    response.headers["Cache-Control"] = "no-store"
    end = datetime.now(UTC)
    hours = {"1h": 1, "4h": 4, "24h": 24}.get(window, 1)
    start = end - timedelta(hours=hours)
    period = (start, end)
    async with await db._connect() as conn:
        await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                f"""SELECT count(*) AS requests FROM gateway_requests
                    WHERE observed_at >= %s AND observed_at < %s
                    AND {live_feed.INCLUDE_REQUEST}""",
                period,
            )
            requests = (await cur.fetchone())["requests"]
            await cur.execute(
                """SELECT source, count(*) AS alerts FROM incidents
                   WHERE COALESCE(event_observed_at, created_at) >= %s
                     AND COALESCE(event_observed_at, created_at) < %s
                     AND source IN ('suricata', 'wazuh')
                   GROUP BY source""",
                period,
            )
            counts = {row["source"]: row["alerts"] for row in await cur.fetchall()}
            await cur.execute(
                f"""SELECT {gateway_flow.INCIDENT_FIELDS} FROM incidents
                    WHERE COALESCE(event_observed_at, created_at) >= %s
                      AND COALESCE(event_observed_at, created_at) < %s
                      AND source = 'crowdsec' AND kind = 'waf'""",
                period,
            )
            blocked = 0
            async for row in cur:
                if gateway_flow.incident_record(row)["outcome"] == "waf_block":
                    blocked += 1
    return {
        "start": start,
        "end": end,
        "window": window,
        "requests": requests,
        "waf_block": blocked,
        "ids": counts.get("suricata", 0),
        "edr": counts.get("wazuh", 0),
    }


@router.get("/api/v1/gateway-flow/arena/visibility")
async def visibility(response: Response):
    response.headers["Cache-Control"] = "no-store"
    return await telemetry.visibility()
