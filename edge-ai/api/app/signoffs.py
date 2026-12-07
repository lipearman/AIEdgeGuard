"""Independent evidence sign-off (maker/checker) for candidate evidence cases.

A sign-off pins one case and one retained-evidence check (case_checks). The
maker (a named analyst) states why the evidence supports the case; a checker
who is a DIFFERENT named account confirms or disputes it. Both must be
password + TOTP sessions: the break-glass Operation Key and the ungated dev
mode never count as a person.

Outcome (derived, never stored as free text):
  awaiting_checker        maker signed, no checker yet
  disputed                the checker disagreed
  independently_verified  checker confirmed AND the pinned check is fully
                          consistent AND the consistent evidence comes from
                          at least two independent source families
  confirmed_limited       checker confirmed, but the evidence is single-family
                          or the check was not fully consistent

Source families: the gateway access log and CrowdSec are ONE family (CrowdSec
reads the gateway's own log), Suricata is network IDS, Wazuh is host.
"Independent" here means two people and two sensor families, not proof of
causation or source authenticity.
"""

import json
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from app import identity
from app.integrations import db

FAMILY = {"http_gateway": "gateway", "crowdsec": "gateway", "suricata": "network_ids", "wazuh": "host"}
IGNORED_SOURCES = {"stored_policy_record", "", None}
MIN_FAMILIES = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_signoffs (
 id uuid PRIMARY KEY, case_id uuid NOT NULL REFERENCES evidence_cases(id),
 check_id uuid NOT NULL REFERENCES case_checks(id),
 maker_user_id uuid NOT NULL, maker_username text NOT NULL, maker_rationale text NOT NULL,
 check_state text NOT NULL, families jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS evidence_signoffs_case ON evidence_signoffs(case_id, created_at);
CREATE TABLE IF NOT EXISTS evidence_signoff_checks (
 signoff_id uuid PRIMARY KEY REFERENCES evidence_signoffs(id),
 checker_user_id uuid NOT NULL, checker_username text NOT NULL,
 verdict text NOT NULL CHECK (verdict IN ('confirmed','disputed')),
 rationale text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION reject_signoff_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'Evidence sign-offs are append-only'; END; $$;
DROP TRIGGER IF EXISTS immutable_evidence_signoffs ON evidence_signoffs;
CREATE TRIGGER immutable_evidence_signoffs BEFORE UPDATE OR DELETE ON evidence_signoffs
 FOR EACH ROW EXECUTE FUNCTION reject_signoff_mutation();
DROP TRIGGER IF EXISTS immutable_evidence_signoff_checks ON evidence_signoff_checks;
CREATE TRIGGER immutable_evidence_signoff_checks BEFORE UPDATE OR DELETE ON evidence_signoff_checks
 FOR EACH ROW EXECUTE FUNCTION reject_signoff_mutation();
"""

router = APIRouter(prefix="/api/v1/evidence-signoffs", tags=["Independent evidence sign-off"])
require_analyst = identity.require("analyst")


async def init_schema() -> None:
    async with await db._connect() as conn:
        await conn.execute(SCHEMA)
        await conn.commit()


def families(graph: dict, report: dict) -> list[str]:
    """Source families of event nodes that the check found consistent."""
    consistent = {n.get("node") for n in report.get("nodes") or [] if n.get("state") == "consistent"}
    out = set()
    for node in graph.get("nodes") or []:
        source = node.get("source")
        if node.get("id") in consistent and source not in IGNORED_SOURCES:
            out.add(FAMILY.get(source, str(source)))
    return sorted(out)


def outcome(row: dict) -> str:
    verdict = row.get("verdict")
    if not verdict:
        return "awaiting_checker"
    if verdict == "disputed":
        return "disputed"
    fams = row.get("families") or []
    if row.get("check_state") == "consistent_with_retained_evidence" and len(fams) >= MIN_FAMILIES:
        return "independently_verified"
    return "confirmed_limited"


def _named(p: identity.Principal) -> None:
    if not p.named:
        raise HTTPException(
            403, "evidence sign-off needs a named account (password + TOTP); the break-glass key cannot sign"
        )


class MakerInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    case_id: UUID
    check_id: UUID
    rationale: str = Field(min_length=12, max_length=2000, pattern=r"^[^\x00]*$")


class CheckerInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    verdict: Literal["confirmed", "disputed"]
    rationale: str = Field(min_length=12, max_length=2000, pattern=r"^[^\x00]*$")


SELECT = """
SELECT s.*, c.checker_username, c.verdict, c.rationale AS checker_rationale,
       c.created_at AS checked_at
  FROM evidence_signoffs s LEFT JOIN evidence_signoff_checks c ON c.signoff_id = s.id
"""


def _public(row: dict) -> dict:
    row = dict(row)
    row.pop("maker_user_id", None)
    row["outcome"] = outcome(row)
    return row


@router.post("")
async def create_signoff(body: MakerInput, p: identity.Principal = Depends(require_analyst)) -> dict:
    _named(p)
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            "SELECT k.report, e.graph FROM case_checks k JOIN evidence_cases e ON e.id = k.case_id WHERE k.id=%s AND k.case_id=%s",
            (body.check_id, body.case_id),
        )
        row = await cur.fetchone()
        if not row:
            raise HTTPException(404, "check not found for this case")
        report = row["report"] if isinstance(row["report"], dict) else json.loads(row["report"])
        graph = row["graph"] if isinstance(row["graph"], dict) else json.loads(row["graph"])
        fams = families(graph, report)
        sid = uuid4()
        await cur.execute(
            "INSERT INTO evidence_signoffs(id,case_id,check_id,maker_user_id,maker_username,maker_rationale,check_state,families) VALUES (%s,%s,%s,%s,%s,%s,%s,%s::jsonb)",
            (sid, body.case_id, body.check_id, p.user_id, p.username, body.rationale, str(report.get("state", "")), json.dumps(fams)),
        )
        await cur.execute(SELECT + " WHERE s.id=%s", (sid,))
        out = await cur.fetchone()
        await conn.commit()
    return _public(out)


@router.post("/{signoff_id}/check")
async def check_signoff(signoff_id: UUID, body: CheckerInput, p: identity.Principal = Depends(require_analyst)) -> dict:
    _named(p)
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute("SELECT maker_user_id FROM evidence_signoffs WHERE id=%s FOR UPDATE", (signoff_id,))
        row = await cur.fetchone()
        if not row:
            raise HTTPException(404, "sign-off not found")
        if str(row["maker_user_id"]) == p.user_id:
            raise HTTPException(403, "the checker must be a different person from the maker")
        await cur.execute(
            "INSERT INTO evidence_signoff_checks(signoff_id,checker_user_id,checker_username,verdict,rationale) VALUES (%s,%s,%s,%s,%s) ON CONFLICT (signoff_id) DO NOTHING RETURNING signoff_id",
            (signoff_id, p.user_id, p.username, body.verdict, body.rationale),
        )
        if not await cur.fetchone():
            raise HTTPException(409, "this sign-off already has a checker decision")
        await cur.execute(SELECT + " WHERE s.id=%s", (signoff_id,))
        out = await cur.fetchone()
        await conn.commit()
    return _public(out)


@router.get("")
async def list_signoffs(case_id: UUID = Query(...)) -> list[dict]:
    async with await db._connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(SELECT + " WHERE s.case_id=%s ORDER BY s.created_at DESC LIMIT 100", (case_id,))
        return [_public(r) for r in await cur.fetchall()]
