"""Read-only Gateway Flow projections from retained requests and sensor alerts."""

import ipaddress
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Query, Response
from psycopg.rows import dict_row

from app import cases
from app.integrations import dashboard_db, db

router = APIRouter(prefix="/api/v1/gateway-flow", tags=["Gateway Flow"])
Layer = Literal["http", "ids", "edr"]
Window = Literal["1h", "4h", "24h"]
WINDOWS = {"1h": (60, 5), "4h": (240, 10), "24h": (1440, 15)}
SOURCES = {"http": "crowdsec", "ids": "suricata", "edr": "wazuh"}
LIMIT = 10000
UNKNOWN = "Unknown"
CGNAT = ipaddress.ip_network("100.64.0.0/10")
REQUEST_FIELDS = """id, observed_at, source_ip, method, host, status, duration_ns, router,
    split_part(path,'?',1) AS path, raw->>'OriginStatus' AS origin_status,
    raw->>'request_User-Agent' AS user_agent,
    NULLIF(raw->>'origin_Content-Type','') IS NOT NULL AS origin_header"""
INCIDENT_FIELDS = """id, alert_id, source, kind, source_ip, severity, reason, created_at,
    event_observed_at, event_time_state, event"""


def obj(value):
    return value if isinstance(value, dict) else {}


def clean(value, limit=180):
    return str(value or "").strip()[:limit]


def number(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def zone(peer):
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return UNKNOWN
    if address.version == 4 and address in CGNAT:
        return "CGNAT / tailnet-range peer"
    if address.is_loopback:
        return "Loopback peer"
    if address.is_global:
        return "Public IP peer"
    if address.is_private:
        return "Private IP peer"
    return UNKNOWN


def device(user_agent):
    ua = user_agent.casefold()
    if any(word in ua for word in ("bot", "crawler", "spider")):
        return "Bot (User-Agent)"
    if any(word in ua for word in ("ipad", "tablet")):
        return "Tablet (User-Agent)"
    if any(word in ua for word in ("mobile", "iphone", "android")):
        return "Mobile (User-Agent)"
    if any(word in ua for word in ("windows", "macintosh", "x11", "linux")):
        return "Desktop (User-Agent)"
    return UNKNOWN


def request_record(row):
    peer = clean(row["source_ip"])
    host, route = clean(row["host"]), clean(row["router"])
    status = row["status"]
    origin = number(row["origin_status"]) if row["origin_status"] is not None else None
    outcome = "response"
    if origin in (502, 504):
        outcome = "upstream_error"
    elif (origin is not None and 100 <= origin <= 599) or (
        origin is None and row["origin_header"]
    ):
        outcome = "forwarded"
    elif status == 403:
        outcome = "unverified"
    ua = clean(row["user_agent"], 400)
    origin_evidence = ""
    if outcome == "forwarded":
        origin_evidence = (
            "Traefik OriginStatus" if origin else "Traefik origin response header"
        )
    return {
        "id": row["id"],
        "collection": "requests",
        "time": row["observed_at"],
        "time_basis": "Traefik StartUTC",
        "source": peer or "Unrecorded peer",
        "target": host or "Unrecorded host",
        "target_detail": route,
        "target_key": [host, route],
        "zone": zone(peer),
        "country": UNKNOWN,
        "provider": UNKNOWN,
        "device": device(ua),
        "user_agent": ua,
        "outcome": outcome,
        "title": f"{clean(row['method'], 12)} {clean(row['path'], 400)}".strip(),
        "status": status,
        "origin_status": origin,
        "origin_evidence": origin_evidence,
        "duration_ms": round(row["duration_ns"] / 1e6, 2),
    }


def waf_record(row, raw, record):
    meta = raw.get("meta")
    meta = (
        {
            item["key"]: item.get("value")
            for item in meta
            if isinstance(item, dict) and isinstance(item.get("key"), str)
        }
        if isinstance(meta, list)
        else {}
    )
    source = obj(raw.get("source"))
    target = clean(meta.get("target_fqdn") or meta.get("http_host"))
    uri = clean(meta.get("target_uri") or meta.get("uri"), 800)
    try:
        parsed = urlsplit(uri)
        target = target or (parsed.netloc if parsed.scheme in ("http", "https") else "")
        path = parsed.path
    except ValueError:
        path = ""
    scenario = clean(raw.get("scenario"))
    # The CRS scenario prefix records in-band blocking. Generic WAF alerts,
    # IP decisions and simulated runs never establish an HTTP block.
    blocked = raw.get("simulated") is False and (
        scenario.casefold().startswith("anomaly score block:")
        or clean(meta.get("appsec_action")).casefold() in {"block", "blocked"}
    )
    return {
        **record,
        "source": clean(row["source_ip"]) or "Unrecorded source",
        "target": target or "Host unrecorded",
        "target_detail": "",
        "target_key": [target, ""],
        "zone": zone(clean(row["source_ip"])),
        "country": clean(source.get("cn")) or UNKNOWN,
        "provider": clean(source.get("as_name")) or UNKNOWN,
        "outcome": "waf_block" if blocked else "waf_alert",
        "title": scenario or clean(meta.get("name")) or "AppSec alert",
        "rule": clean(meta.get("name")),
        "path": clean(path, 400),
        "method": clean(meta.get("method"), 12),
    }


def incident_record(row):
    raw = cases.raw_event(row)
    record = {
        "id": row["id"],
        "collection": "incidents",
        "alert_id": row["alert_id"],
        "time": row["event_observed_at"] or row["created_at"],
        "time_basis": "Sensor timestamp" if row["event_observed_at"] else "Ingest time",
        "title": clean(row["reason"], 240),
        "severity": row["severity"],
    }
    if row["source"] == "crowdsec":
        return waf_record(row, raw, record)
    if row["source"] == "suricata":
        alert = obj(raw.get("alert"))
        src, dest = clean(raw.get("src_ip")), clean(raw.get("dest_ip"))
        proto, port = clean(raw.get("proto"), 20), clean(raw.get("dest_port"), 12)
        return {
            **record,
            "source": src or "Unrecorded source",
            "target": dest or "Unrecorded endpoint",
            "target_detail": " ".join(filter(None, [proto, port])),
            "target_key": [dest, proto, port],
            "outcome": "ids",
            "source_port": raw.get("src_port"),
            "destination_port": raw.get("dest_port"),
            "interface": clean(raw.get("in_iface")),
            "protocol": proto,
            "rule": clean(alert.get("signature_id")),
            "sensor_level": alert.get("severity"),
            "target_ip": dest,
        }
    agent, rule = obj(raw.get("agent")), obj(raw.get("rule"))
    name, agent_id = clean(agent.get("name")), clean(agent.get("id"), 32)
    host = name or clean(agent.get("ip")) or "Unrecorded host"
    return {
        **record,
        "source": f"{host} · {agent_id}" if agent_id else host,
        "target": host,
        "target_detail": f"Agent {agent_id}" if agent_id else "",
        "target_key": [agent_id, "" if agent_id else host],
        "outcome": "edr",
        "agent_id": agent_id,
        "target_ip": clean(agent.get("ip")),
        "rule": clean(rule.get("id")),
        "sensor_level": rule.get("level"),
        "remote_ip": clean(row["source_ip"]),
    }


async def fetch_rows(conn, layer, start, end, pattern):
    async with conn.cursor(row_factory=dict_row) as cur:
        if layer == "http":
            await cur.execute(
                f"""SELECT {REQUEST_FIELDS} FROM gateway_requests
                WHERE observed_at >= %s AND observed_at < %s
                  AND (%s = '' OR source_ip ILIKE %s OR host ILIKE %s OR router ILIKE %s)
                ORDER BY observed_at DESC,id DESC LIMIT %s""",
                (start, end, pattern, pattern, pattern, pattern, LIMIT + 1),
            )
            requests = await cur.fetchall()
        else:
            requests = []
        await cur.execute(
            f"""SELECT {INCIDENT_FIELDS} FROM incidents
            WHERE source=%s AND (%s <> 'crowdsec' OR kind='waf')
              AND COALESCE(event_observed_at,created_at) >= %s
              AND COALESCE(event_observed_at,created_at) < %s
              AND (%s = '' OR source_ip ILIKE %s OR reason ILIKE %s
                   OR event->'event'->'agent'->>'name' ILIKE %s
                   OR event->'event'->'agent'->>'id' ILIKE %s
                   OR event->'event'->>'dest_ip' ILIKE %s
                   OR event->'event'->>'in_iface' ILIKE %s
                   OR (source='crowdsec' AND EXISTS (
                       SELECT 1 FROM jsonb_array_elements(
                           CASE WHEN jsonb_typeof(event->'event'->'meta')='array'
                           THEN event->'event'->'meta' ELSE '[]'::jsonb END
                       ) meta WHERE meta->>'key' IN ('target_fqdn','http_host','name')
                           AND meta->>'value' ILIKE %s)))
            ORDER BY COALESCE(event_observed_at,created_at) DESC,id DESC LIMIT %s""",
            (SOURCES[layer], SOURCES[layer], start, end, *([pattern] * 8), LIMIT + 1),
        )
        incidents = await cur.fetchall()
    return requests, incidents


def aggregate(records, layer, start, minutes, bins, top, baseline):
    by_source = defaultdict(list)
    by_target = defaultdict(list)
    by_outcome = defaultdict(list)
    for row in records:
        by_source[row["source"]].append(row)
        if row["collection"] == "requests" or layer != "http":
            by_target[tuple(row["target_key"])].append(row)
        if len(by_outcome[row["outcome"]]) < 12:
            by_outcome[row["outcome"]].append(row)
    request_totals = Counter(row["outcome"] for row in records)
    series = []
    chart_rows = [
        row for row in records if row["collection"] == "requests" or layer != "http"
    ]
    ranked = Counter(row["source"] for row in chart_rows).most_common(top)
    allowed = {source for source, _ in ranked}
    for source, total in ranked:
        counts = [0] * bins
        for row in by_source[source]:
            if layer == "http" and row["collection"] != "requests":
                continue
            index = int((row["time"] - start).total_seconds() // (minutes * 60))
            if 0 <= index < bins:
                counts[index] += 1
        latest = next(
            row
            for row in by_source[source]
            if layer != "http" or row["collection"] == "requests"
        )
        series.append(
            {
                "source": source,
                "counts": counts,
                "count": total,
                "prior_mean": baseline.get(source),
                "latest": latest,
            }
        )
    targets = []
    for _, rows in sorted(by_target.items(), key=lambda entry: -len(entry[1])):
        if len(targets) == top:
            break
        row = rows[0]
        outcomes = Counter(r["outcome"] for r in rows)
        contributors = Counter(
            (r["source"], r["outcome"]) for r in rows if r["source"] in allowed
        )
        targets.append(
            {
                "name": row["target"],
                "detail": row["target_detail"],
                "count": len(rows),
                "records": rows[:10],
                "outcomes": outcomes,
                "contributors": contributors.most_common(20),
            }
        )
    group_field = {"http": "zone", "ids": "interface", "edr": "target_detail"}[layer]
    groups = Counter(row.get(group_field) or UNKNOWN for row in chart_rows)
    countries = Counter(row["country"] for row in records if "country" in row)
    return {
        "total": len(records),
        "outcomes": request_totals,
        "series": series,
        "targets": targets,
        "groups": groups.most_common(8),
        "countries": countries.most_common(5),
        "recent": records[:15],
        "outcome_records": by_outcome,
        "alert_records": [row for row in records if row["collection"] == "incidents"][
            :12
        ],
    }


def order_series(records, layer, start, minutes, bins, top):
    """Keep each line tied to an observed source, destination and outcome."""
    groups = defaultdict(list)
    for row in records:
        groups[(row["source"], tuple(row["target_key"]), row["outcome"])].append(row)
    ranked = sorted(groups.values(), key=len, reverse=True)[:top]
    series = []
    for rows in ranked:
        counts = [0] * bins
        for row in rows:
            slot = int((row["time"] - start).total_seconds() // (minutes * 60))
            if 0 <= slot < bins:
                counts[slot] += 1
        newest = rows[0]
        dimension = {"http": "zone", "ids": "interface", "edr": "target_detail"}[layer]
        series.append(
            {
                "source": newest["source"],
                "destination": newest["target"],
                "destination_detail": newest["target_detail"],
                "group": newest.get(dimension) or UNKNOWN,
                "outcome": newest["outcome"],
                "counts": counts,
                "total": sum(counts),
                "records": rows[:10],
            }
        )
    return {"tracks": series, "total": len(records), "track_count": len(groups)}


@router.get("/{layer}")
async def flow(
    layer: Layer,
    response: Response,
    window: Window = "24h",
    top: Literal["20", "40", "80"] = "20",
    q: str = Query("", max_length=120),
    shape: Literal["classic", "order"] = "classic",
):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    span, interval = WINDOWS[window]
    now = datetime.now(UTC)
    boundary = now.replace(second=0, microsecond=0) - timedelta(
        minutes=now.minute % interval
    )
    end = boundary + timedelta(minutes=interval)
    start = end - timedelta(minutes=span)
    q = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{q}%" if q else ""
    async with await db._connect() as conn:
        await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        requests, incidents = await fetch_rows(conn, layer, start, now, pattern)
        baseline = {}
        if (
            shape == "classic"
            and layer == "http"
            and requests
            and len(requests) <= LIMIT
        ):
            async with conn.cursor() as cur:
                await cur.execute(
                    """SELECT source_ip,count(*) FROM gateway_requests
                       WHERE observed_at >= %s AND observed_at < %s AND source_ip=ANY(%s)
                         AND (%s = '' OR source_ip ILIKE %s OR host ILIKE %s OR router ILIKE %s)
                       GROUP BY source_ip""",
                    (
                        start - timedelta(minutes=span),
                        start,
                        list({r["source_ip"] for r in requests}),
                        pattern,
                        pattern,
                        pattern,
                        pattern,
                    ),
                )
                baseline = {
                    peer: count / (span // interval)
                    for peer, count in await cur.fetchall()
                }
    records = [request_record(row) for row in requests[:LIMIT]]
    records.extend(incident_record(row) for row in incidents[:LIMIT])
    records.sort(key=lambda row: (row["time"], row["id"]), reverse=True)
    bins = span // interval
    data = (
        order_series(records, layer, start, interval, bins, int(top))
        if shape == "order"
        else aggregate(records, layer, start, interval, bins, int(top), baseline)
    )
    return {
        **data,
        "start": start,
        "end": now,
        "interval": interval,
        "bins": bins,
        "layer": layer,
        "sampled": len(requests) > LIMIT or len(incidents) > LIMIT,
        "limit": LIMIT,
    }


@router.get("/details/{collection}/{item_id}")
async def record_detail(
    collection: Literal["requests", "incidents"], item_id: int, response: Response
):
    response.headers["Cache-Control"] = "no-store"
    row = await dashboard_db.detail(collection, item_id)
    if not row:
        raise HTTPException(404, "Record no longer retained")
    if collection == "requests":
        raw = obj(row["raw"])
        return request_record(
            {
                **row,
                "path": row["path"].partition("?")[0],
                "origin_status": raw.get("OriginStatus"),
                "user_agent": raw.get("request_User-Agent"),
                "origin_header": bool(raw.get("origin_Content-Type")),
            }
        )
    if row["source"] in ("suricata", "wazuh") or (
        row["source"] == "crowdsec" and row["kind"] == "waf"
    ):
        return incident_record(row)
    raise HTTPException(404, "Record does not belong to a Gateway Flow layer")
