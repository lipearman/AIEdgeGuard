"""Compare registered Docker health routes and retain their evidence."""

import asyncio
import ipaddress
import json
import logging
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from fastapi.responses import FileResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, TypeAdapter, ValidationError, field_validator, model_validator

from app import cases, gateway_flow, identity
from app.config import settings
from app.integrations import db, ollama_client

router = APIRouter(tags=["Project Comparison"])
API = "/api/v1/project-comparison"
require_viewer = identity.require("viewer")
require_analyst = identity.require("analyst")
log = logging.getLogger(__name__)
ShortText = Annotated[str, Field(min_length=1, max_length=120)]
REVIEW_PROMPT = """สรุปผลเปรียบเทียบ Direct และ Protected เป็นภาษาไทยสำหรับนักวิเคราะห์ SOC
ใช้เฉพาะข้อเท็จจริงจาก JSON ที่ให้มา ผล HTTP และเวลาเป็นผลวัดของรอบเดียว
Cite evidence only using the exact supplied keys. Candidate evidence is provisional.
evidence_ids must contain values from evidence[].key (for example Traefik:123),
never JSON field names. Use an empty array when no source can be cited.
Use the supplied waf_assessment verbatim in meaning. A 403 alone is not proof of a WAF block.
Avoid claims of exploitation, repaired vulnerabilities, or general gateway overhead.
If evidence is missing, state what is missing. Do not recommend or initiate enforcement actions.
Return JSON only with keys summary (Thai text, at most 700 characters),
limitations (Thai text, at most 500 characters), evidence_ids (array of cited keys, at most 12)."""


class ModelReview(BaseModel):
    summary: str = Field(min_length=1, max_length=700)
    limitations: str = Field(min_length=1, max_length=500)
    evidence_ids: list[str] = Field(max_length=12)

SCHEMA = """
CREATE TABLE IF NOT EXISTS project_comparison_runs (
    id uuid PRIMARY KEY, project_id text NOT NULL, created_at timestamptz NOT NULL,
    actor text NOT NULL, details jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS project_comparison_history
ON project_comparison_runs (project_id, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS project_comparison_reviews (
    id bigserial PRIMARY KEY,
    run_id uuid NOT NULL REFERENCES project_comparison_runs(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL,
    result jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS project_comparison_reviews_run
ON project_comparison_reviews (run_id, id DESC);
"""


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Project(Payload):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    name: ShortText
    environment: ShortText
    version: ShortText
    direct: HttpUrl
    protected: HttpUrl
    protected_host: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
    protected_router: ShortText
    ids_destination: str | None = None
    wazuh_agent_id: str | None = Field(default=None, pattern=r"^[0-9]{3,16}$")

    @field_validator("ids_destination")
    @classmethod
    def validate_destination(cls, value):
        return str(ipaddress.ip_address(value)) if value is not None else None

    @field_validator("direct", "protected")
    @classmethod
    def fixed_route(cls, url: HttpUrl) -> HttpUrl:
        if url.username or url.password or url.query is not None or url.fragment is not None:
            raise ValueError("Register a fixed HTTP health URL without credentials, query or fragment")
        return url

    @model_validator(mode="after")
    def separate_routes(self):
        if self.direct.host == self.protected.host:
            raise ValueError("Register distinct Docker and gateway hosts")
        return self

    def public(self):
        return self.model_dump(include={"id", "name", "environment", "version"})


project_list = TypeAdapter(Annotated[list[Project], Field(max_length=100)])


def projects():
    try:
        entries = project_list.validate_json(settings.comparison_projects_json)
        registered = {entry.id: entry for entry in entries}
        if len(registered) != len(entries):
            raise ValueError("Duplicate project ID")
        return registered
    except (ValidationError, ValueError):
        log.error("Invalid COMPARISON_PROJECTS_JSON registry")
        raise HTTPException(503, "Project registry is invalid; contact an administrator") from None


class RunInput(Payload):
    project_id: ShortText


class ImportedResult(Payload):
    status: int | None = Field(default=None, ge=100, le=599)
    latency_ms: float | None = Field(default=None, ge=0, le=300000)
    reference: ShortText


class ImportInput(RunInput):
    version: ShortText
    case: ShortText
    direct: ImportedResult
    protected: ImportedResult | None = None


async def init_schema():
    async with await db._connect() as conn:
        await conn.execute(SCHEMA)


def current_project(project_id: str):
    project = projects().get(project_id)
    if not project:
        raise HTTPException(404, "Project is not registered")
    return project


def operator_required(who: identity.Principal):
    if who.method == "ungated":
        raise HTTPException(403, "Configure operator authentication to use Project Comparison")


def no_cache(response: Response):
    response.headers["Cache-Control"] = "no-store"


@router.get("/project-comparison", include_in_schema=False)
async def page():
    return FileResponse(Path(__file__).parent / "static" / "project-comparison.html")


@router.get(f"{API}/projects")
async def list_projects(response: Response, who=Depends(require_viewer)):
    operator_required(who)
    no_cache(response)
    return {"projects": [entry.public() for entry in projects().values()]}


async def probe(client: httpx.AsyncClient, url: HttpUrl, request_id: UUID, host: str | None = None):
    started = time.perf_counter()
    status = None
    outcome = "response"
    try:
        async with asyncio.timeout(6):
            headers = {
                "X-Request-ID": str(request_id),
                "Accept": "application/json, text/plain, */*",
            }
            if host:
                headers["Host"] = host
            async with client.stream("GET", str(url), headers=headers) as response:
                status = response.status_code
    except (TimeoutError, httpx.TimeoutException):
        outcome = "timeout"
    except httpx.RequestError:
        outcome = "unreachable"
    return {"status": status, "latency_ms": round((time.perf_counter() - started) * 1000, 1),
            "outcome": outcome, "request_id": str(request_id)}


async def save(cur, run_id, started, who, project, details):
    await cur.execute(
        "INSERT INTO project_comparison_runs (id,project_id,created_at,actor,details) VALUES (%s,%s,%s,%s,%s)",
        (run_id, project.id, started, who.username, Jsonb(details)),
    )
    return {"id": run_id, "created_at": started, **details}


@router.post(f"{API}/runs", status_code=201)
async def run(body: RunInput, response: Response, who=Depends(require_analyst)):
    operator_required(who)
    no_cache(response)
    project = current_project(body.project_id)
    run_id = uuid4()
    async with await db._connect() as conn, conn.cursor() as cur:
        await cur.execute("SELECT pg_try_advisory_xact_lock(hashtext(%s)::bigint)", (f"comparison:{project.id}",))
        if not (await cur.fetchone())[0]:
            raise HTTPException(409, "A comparison is already running for this project")
        await cur.execute(
            """SELECT 1 FROM project_comparison_runs
               WHERE project_id=%s AND created_at>now()-interval '10 seconds'
                 AND details->>'kind'='probe' LIMIT 1""", (project.id,),
        )
        if await cur.fetchone():
            raise HTTPException(429, "Wait 10 seconds between checks for this project")
        started = datetime.now(UTC)
        async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=5) as client:
            direct, protected = await asyncio.gather(
                probe(client, project.direct, uuid4()),
                probe(client, project.protected, run_id, project.protected_host),
            )
        details = {"project": project.public(), "kind": "probe", "case": "HTTP health check",
                   "direct": direct, "protected": protected,
                   "gateway_binding": {
                       "host": project.protected_host or project.protected.host,
                       "router": project.protected_router,
                       "ids_destination": project.ids_destination,
                       "wazuh_agent_id": project.wazuh_agent_id,
                   }}
        return await save(cur, run_id, started, who, project, details)


@router.post(f"{API}/imports", status_code=201)
async def import_result(body: ImportInput, response: Response, who=Depends(require_analyst)):
    operator_required(who)
    no_cache(response)
    project = current_project(body.project_id)
    if body.version != project.version:
        raise HTTPException(422, "Report version does not match the selected project")
    details = {"project": project.public(), "kind": "import", "case": body.case,
               "direct": body.direct.model_dump(), "protected": body.protected.model_dump() if body.protected else None}
    async with await db._connect() as conn, conn.cursor() as cur:
        return await save(cur, uuid4(), datetime.now(UTC), who, project, details)


@router.get(f"{API}/runs")
async def history(response: Response, project_id: ShortText,
                  page: int = Query(1, ge=1, le=5000), who=Depends(require_viewer)):
    operator_required(who)
    no_cache(response)
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            """SELECT id,created_at,details->>'kind' AS kind,details->>'case' AS "case",
                      details->'project'->>'version' AS version
               FROM project_comparison_runs WHERE project_id=%s
               ORDER BY created_at DESC,id DESC LIMIT 21 OFFSET %s""",
            (project_id, (page - 1) * 20),
        )
        rows = await cur.fetchall()
    return {"runs": rows[:20], "has_next": len(rows) > 20}


@router.get(f"{API}/runs/{{run_id}}")
async def run_detail(run_id: UUID, response: Response, who=Depends(require_viewer)):
    operator_required(who)
    no_cache(response)
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute("SELECT id,created_at,details FROM project_comparison_runs WHERE id=%s", (run_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(404, "Run not found")
        report = {"id": row["id"], "created_at": row["created_at"], **row["details"], "evidence": []}
        await cur.execute(
            """SELECT id,created_at,result FROM project_comparison_reviews
               WHERE run_id=%s ORDER BY id DESC LIMIT 1""",
            (run_id,),
        )
        saved = await cur.fetchone()
        report["latest_review"] = saved_review(saved) if saved else None
        binding = report.pop("gateway_binding", None)
        if not binding:
            return report
        start = row["created_at"]
        await cur.execute(
            """SELECT id, observed_at, status, router, source_ip, path, raw->>'OriginStatus' AS origin_status
               FROM gateway_requests
               WHERE observed_at BETWEEN %s AND %s AND method='GET'
                 AND host=%s AND router=%s
                 AND COALESCE(raw->>'request_X-Request-Id',raw->>'request_X-Request-ID')=%s
               ORDER BY observed_at,id LIMIT 2""",
            (start - timedelta(seconds=2), start + timedelta(seconds=12),
             binding["host"], binding["router"], str(run_id)),
        )
        matches = await cur.fetchall()
        gateway = matches[0] if len(matches) == 1 else None
        if gateway:
            report["evidence"] = [{
                **{key: gateway[key] for key in ("id", "status", "origin_status")},
                "observed_at": gateway["observed_at"], "source": "Traefik",
                "route": "protected", "match": "request_id",
            }]
        await cur.execute(
            f"""SELECT {gateway_flow.INCIDENT_FIELDS} FROM incidents
                WHERE COALESCE(event_observed_at,created_at) BETWEEN %s AND %s
                  AND event_observed_at IS NOT NULL
                  AND (source IN ('suricata','wazuh') OR (source='crowdsec' AND kind='waf'))
                LIMIT 501""",
            (start - timedelta(seconds=2), start + timedelta(seconds=12)),
        )
        sensor_rows = await cur.fetchall()
        if len(sensor_rows) <= 500:
            report["evidence"].extend(sensor_matches(sensor_rows, report, binding, gateway))
        report["sensor_window_limited"] = len(sensor_rows) > 500
        return report


@router.get(f"{API}/runs/{{run_id}}/baselines")
async def baselines(
    run_id: UUID, response: Response, before: UUID | None = None,
    who=Depends(require_viewer),
):
    """Find older runs of the same project, environment, case and capture method."""
    operator_required(who)
    no_cache(response)
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            "SELECT project_id, created_at, details FROM project_comparison_runs WHERE id=%s",
            (run_id,),
        )
        current = await cur.fetchone()
        if not current:
            raise HTTPException(404, "Run not found")
        details = current["details"]
        await cur.execute(
            """SELECT id,created_at,details->'project'->>'version' AS version,
                      details->'direct' AS direct,details->'protected' AS protected
               FROM project_comparison_runs WHERE project_id=%s AND created_at<%s
                 AND details->'project'->>'environment'=%s
                 AND details->>'case'=%s AND details->>'kind'=%s
                 AND (%s::uuid IS NULL OR (created_at,id) < (
                     SELECT created_at,id FROM project_comparison_runs WHERE id=%s AND project_id=%s
                 ))
               ORDER BY created_at DESC,id DESC LIMIT 21""",
            (current["project_id"], current["created_at"], details["project"]["environment"],
             details["case"], details["kind"], before, before, current["project_id"]),
        )
        rows = await cur.fetchall()
    return {"runs": rows[:20], "next_before": rows[19]["id"] if len(rows) > 20 else None}


SENSOR_NAMES = {"crowdsec": "CrowdSec", "suricata": "Suricata", "wazuh": "Wazuh"}
REQUEST_ID_KEYS = {"requestid", "xrequestid", "httprequestid", "httpxrequestid"}


def sensor_request_ids(raw):
    """Accept explicit request identifiers from structured sensor fields only."""
    def fields(data):
        for key, value in data.items():
            if re.sub(r"[^a-z0-9]", "", key.lower()) in REQUEST_ID_KEYS and isinstance(value, str):
                yield value

    found = set(fields(raw))
    for namespace in ("http", "data"):
        found.update(fields(gateway_flow.obj(raw.get(namespace))))
    metadata = raw.get("meta")
    for meta in metadata if isinstance(metadata, list) else []:
        if isinstance(meta, dict) and isinstance(meta.get("key"), str):
            found.update(fields({meta["key"]: meta.get("value")}))
    return found


def sensor_matches(rows, report, binding, gateway):
    route_ids = {
        report[route]["request_id"]: route for route in ("direct", "protected")
        if (report.get(route) or {}).get("request_id")
    }
    evidence = []
    for row in rows:
        raw = cases.raw_event(row)
        if raw.get("simulated") is True:
            continue
        source = row["source"]
        record = gateway_flow.incident_record(row)
        exact = sensor_request_ids(raw).intersection(route_ids)
        if len(exact) > 1:
            continue
        if exact:
            route = route_ids[exact.pop()]
            if route == "direct" and source == "crowdsec":
                continue
            match = "request_id"
        else:
            route = "undetermined"
            match = "candidate"
            if source == "crowdsec":
                try:
                    target = urlsplit(f'//{record["target"]}').hostname
                except ValueError:
                    continue
                if not (
                    gateway and gateway["source_ip"] and record["source"] == gateway["source_ip"]
                    and target == binding["host"].lower()
                    and record["path"] == gateway["path"].partition("?")[0]
                ):
                    continue
                route = "protected"
            elif source == "suricata":
                if not binding.get("ids_destination") or record["target_ip"] != binding["ids_destination"]:
                    continue
            elif not binding.get("wazuh_agent_id") or record["agent_id"] != binding["wazuh_agent_id"]:
                continue
        evidence.append({
            "id": row["id"], "observed_at": record["time"], "source": SENSOR_NAMES[source],
            "route": route, "match": match, "outcome": record["outcome"], "severity": record["severity"],
        })
    return sorted(evidence, key=lambda event: (
        event["match"] != "request_id", event["observed_at"], event["id"],
    ))[:30]


@router.post(f"{API}/runs/{{run_id}}/review")
async def review_run(run_id: UUID, response: Response, who=Depends(require_analyst)):
    operator_required(who)
    no_cache(response)
    if not settings.comparison_autobot_url:
        raise HTTPException(503, "AutoBot is not configured")
    report = await run_detail(run_id, response, who)
    payload = {
        "run_id": str(run_id),
        **{f"{route}_status": (report.get(route) or {}).get("status") for route in ("direct", "protected")},
        "evidence": [{
            "key": f'{event["source"]}:{event["id"]}',
            "source": event["source"], "route": event["route"], "match": event["match"],
            "observed_at": event["observed_at"].isoformat(),
            "outcome": event.get("outcome", "http_response"), "status": event.get("status"),
        } for event in report["evidence"]],
    }
    try:
        async with httpx.AsyncClient(timeout=5, trust_env=False) as client:
            verdict = await client.post(settings.comparison_autobot_url.rstrip("/") + "/review", json=payload)
            verdict.raise_for_status()
            result = verdict.json()
    except (httpx.HTTPError, ValueError):
        raise HTTPException(503, "AutoBot review is temporarily unavailable") from None
    result["llm"] = await analyze_review(payload, report)
    if result["llm"]["status"] == "ready":
        result = await save_review(run_id, who.username, result, payload["evidence"])
    return result


def saved_review(row):
    return {**row["result"], "review_id": row["id"], "saved_at": row["created_at"]}


async def save_review(run_id, actor, result, evidence):
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            """INSERT INTO project_comparison_reviews (run_id,actor,result)
               VALUES (%s,%s,%s) RETURNING id,created_at,result""",
            (run_id, actor, Jsonb({**result, "evidence_snapshot": evidence})),
        )
        return saved_review(await cur.fetchone())


@router.get(f"{API}/runs/{{run_id}}/reviews")
async def review_history(run_id: UUID, response: Response,
                         before: int | None = Query(None, ge=1), who=Depends(require_viewer)):
    operator_required(who)
    no_cache(response)
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute("SELECT 1 FROM project_comparison_runs WHERE id=%s", (run_id,))
        if not await cur.fetchone():
            raise HTTPException(404, "Run not found")
        await cur.execute(
            """SELECT id,created_at,result FROM project_comparison_reviews
               WHERE run_id=%s AND (%s::bigint IS NULL OR id<%s::bigint)
               ORDER BY id DESC LIMIT 11""",
            (run_id, before, before),
        )
        rows = await cur.fetchall()
    return {"reviews": [saved_review(row) for row in rows[:10]],
            "next_before": rows[9]["id"] if len(rows) > 10 else None}


async def analyze_review(payload, report):
    if not payload["evidence"]:
        return {"status": "insufficient_evidence"}
    blocked = any(
        event["source"] == "CrowdSec" and event["outcome"] == "waf_block"
        and event["route"] == "protected" and event["match"] == "request_id"
        for event in payload["evidence"]
    )
    context = {
        **payload,
        "comparison_kind": report["kind"],
        "latency_ms": {
            route: (report.get(route) or {}).get("latency_ms")
            for route in ("direct", "protected")
        },
        "waf_assessment": "confirmed_block" if blocked else "no_linked_block_evidence",
    }
    model = settings.ollama_model
    async with await db._connect() as conn:
        cursor = await conn.execute(
            "SELECT pg_try_advisory_xact_lock(hashtext(%s)::bigint)",
            ("project-comparison:ollama",),
        )
        if not (await cursor.fetchone())[0]:
            return {"status": "busy", "model": model}
        try:
            async with asyncio.timeout(90):
                raw = await ollama_client.chat_json(REVIEW_PROMPT, json.dumps(context))
            review = ModelReview.model_validate(raw)
            known = {event["key"] for event in payload["evidence"]}
            checked_ids = list(dict.fromkeys(key for key in review.evidence_ids if key in known))
        except (TimeoutError, httpx.HTTPError, ValueError, TypeError):
            log.warning("Project Comparison LLM unavailable or returned an invalid review")
            return {"status": "unavailable", "model": model}
    return {
        "status": "ready", "model": model, **review.model_dump(),
        "evidence_ids": checked_ids,
        "citations_incomplete": bool(known) and (
            not checked_ids or any(key not in known for key in review.evidence_ids)
        ),
    }
