"""Read-only AutoBot triage for a bounded, sanitized EdgeGuard report."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from autobot.triage.engine import HeuristicTriage, TriageContext
from decepticon_core.types.ocsf_event import OcsfEvent
from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str = Field(pattern=r"^(Traefik|CrowdSec|Suricata|Wazuh):[0-9]+$")
    source: Literal["Traefik", "CrowdSec", "Suricata", "Wazuh"]
    route: Literal["direct", "protected", "undetermined"]
    observed_at: datetime
    match: Literal["request_id", "candidate"]
    outcome: Literal["http_response", "waf_block", "waf_alert", "ids", "edr"]
    status: int | None = None


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    run_id: UUID
    direct_status: int | None
    protected_status: int | None
    evidence: list[Event] = Field(max_length=31)


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/health")
def health():
    return {"status": "ok", "engine": "bs-autobot 0.1.1"}


@app.post("/review")
def review(body: Review):
    linked = [
        OcsfEvent(
            event_id=event.key, event_type=event.outcome, source=event.source,
            occurred_at=event.observed_at, attributes={"route": event.route, "status": event.status},
        )
        for event in body.evidence if event.match == "request_id"
    ]
    blocks = tuple(event for event in linked if event.event_type == "waf_block"
                   and event.attributes["route"] == "protected")
    triage = None
    if blocks:
        result = HeuristicTriage().assess(TriageContext(
            finding_id=str(body.run_id), rule_names=("CrowdSec AppSec block",), evidence=blocks,
        ))
        triage = {"matched_finding": "crowdsec_appsec_block", "evidence_ids": result.evidence_event_ids}
    return {
        "engine": "bs-autobot 0.1.1 / heuristic",
        "correlated": [event.event_id for event in linked],
        "candidates": [event.key for event in body.evidence if event.match == "candidate"],
        "triage": triage,
    }
