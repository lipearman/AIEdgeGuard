"""Response approvals, throttle removal and host isolation requests.

Approval rules (who may execute a stored decision):
- required_approvals == 1 (blocks, rate limits): one responder approves; the
  approver's identity is recorded in decided_by.
- required_approvals >= 2 (host isolation): maker/checker. The requesting
  responder is approval #1; each further approval must come from a DIFFERENT
  named account (password + TOTP session). The break-glass Operation Key and
  the ungated dev mode never count as a person here. When the count is
  reached, the executor runs. Any responder may reject (a single veto).

Throttle removal is the safe direction (it lifts a restriction), so one
responder may do it directly; it is still recorded as a decision row.
"""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app import identity
from app.agents import defense
from app.config import settings
from app.integrations import db, throttle_store, wazuh_client

AWAITING = "awaiting_second_approval"
router = APIRouter(tags=["Response and containment"])
require_responder = identity.require("responder")


def _approval(p: identity.Principal) -> dict:
    return {
        "user_id": p.user_id or p.method,
        "username": p.username,
        "role": p.role,
        "method": p.method,
        "at": datetime.now(UTC).isoformat(),
    }


async def approve(decision_id: int, p: identity.Principal) -> dict:
    d = await db.get_decision(decision_id)
    if not d:
        raise HTTPException(404, "decision not found")
    need = int(d.get("required_approvals") or 1)
    if need <= 1:
        if d["status"] != "pending_approval":
            raise HTTPException(409, f"decision status is {d['status']}")
        return await _execute(decision_id, "pending_approval", identity.auth_label())

    # ---- two-person rule ----
    if d["status"] != AWAITING:
        raise HTTPException(409, f"decision status is {d['status']}")
    if not p.named:
        raise HTTPException(
            403, "two-person actions need named accounts; the break-glass key cannot approve"
        )
    if not await db.add_approval(decision_id, _approval(p), AWAITING):
        raise HTTPException(409, "you already approved this (a second, different person must approve)")
    d = await db.get_decision(decision_id)
    people = {a.get("user_id") for a in d.get("approvals") or [] if a.get("method") == "session"}
    if len(people) < need:
        return {"decision_id": decision_id, "status": AWAITING, "approvals": len(people), "required": need}
    label = " + ".join(f"user_session_totp:{a['username']}" for a in d["approvals"])
    return await _execute(decision_id, AWAITING, label)


async def _execute(decision_id: int, expected: str, label: str) -> dict:
    try:
        result = await defense.execute_stored(decision_id, expected_status=expected)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except Exception as exc:
        await db.set_decided_by(decision_id, label)
        raise HTTPException(
            502, "execution could not be confirmed; check the enforcement point before retrying"
        ) from exc
    await db.set_decided_by(decision_id, label)
    status = "executed" if result.get("ok") else "failed"
    return {"decision_id": decision_id, "status": status, "result": result, "decided_by": label}


async def reject(decision_id: int) -> dict:
    d = await db.get_decision(decision_id)
    if not d:
        raise HTTPException(404, "decision not found")
    if d["status"] not in ("pending_approval", AWAITING):
        raise HTTPException(409, f"decision status is {d['status']}")
    label = identity.auth_label()
    changed = await db.update_decision_status(
        decision_id, "rejected", result=f"rejected by {label}", expected_status=d["status"]
    )
    if not changed:
        raise HTTPException(409, "decision changed while rejecting; reload")
    await db.set_decided_by(decision_id, label)
    return {"decision_id": decision_id, "status": "rejected", "decided_by": label}


# ------------------------------------------------------------- throttles


@router.get("/api/v1/throttles")
async def list_active_throttles() -> list[dict]:
    """Per-IP gateway throttles currently in force (EdgeGuard rate_limit)."""
    try:
        return await throttle_store.list_throttles()
    except Exception as exc:
        raise HTTPException(502, f"throttle store: {exc}") from exc


class RemoveInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field(default="operator removed throttle", min_length=3, max_length=300)


@router.post("/api/v1/throttles/{ip}/remove")
async def remove_throttle(ip: str, body: RemoveInput | None = None, p: identity.Principal = Depends(require_responder)) -> dict:
    target = defense._target_ip(ip)
    if not target:
        raise HTTPException(422, "invalid IP")
    reason = (body.reason if body else "operator removed throttle")
    label = identity.auth_label()
    decision_id = await db.create_decision(
        incident_alert_id="",
        action="remove_rate_limit",
        target=target,
        duration_seconds=0,
        confidence=1.0,
        severity="low",
        policy_verdict="operator_action",
        policy_reason=f"{reason} ({label})",
        policy_checks=[],
        status="executing",
        proposed_by=label,
    )
    result = await defense.execute("remove_rate_limit", target, 0, justification=reason)
    await db.update_decision_status(decision_id, "executed" if result.get("ok") else "failed", result=str(result))
    await db.set_decided_by(decision_id, label)
    return {"decision_id": decision_id, "ip": target, "result": result, "decided_by": label}


# ------------------------------------------------------- undo (revert)

UNDO = {"temporary_ip_block": "remove_ip_block", "rate_limit": "remove_rate_limit"}


@router.post("/api/v1/decisions/{decision_id}/revert")
async def revert_decision(
    decision_id: int, body: RemoveInput | None = None, p: identity.Principal = Depends(require_responder)
) -> dict:
    """Lift a block or rate limit that was executed (by the policy on its own
    or by an approval) before it expires. Lifting is the safe direction, so
    one responder may do it. The decision stays in the cooldown window, so
    the same action is not repeated on this IP automatically right away."""
    d = await db.get_decision(decision_id)
    if not d:
        raise HTTPException(404, "decision not found")
    undo = UNDO.get(d["action"])
    if not undo:
        raise HTTPException(409, f"action {d['action']} cannot be reverted here")
    label = identity.auth_label()
    reason = body.reason if body else "operator reverted an executed action"
    previous = str(d.get("result") or "")
    claimed = await db.update_decision_status(
        decision_id, "reverted", result=f"{previous} | reverted by {label}"[:2000], expected_status="executed"
    )
    if not claimed:
        raise HTTPException(409, f"decision status is {d['status']}")
    result = await defense.execute(undo, d["target"], 0, justification=f"revert decision #{decision_id}: {reason}")
    if not result.get("ok"):
        await db.update_decision_status(decision_id, "executed", result=previous, expected_status="reverted")
        raise HTTPException(502, f"could not lift: {result.get('detail')}")
    undo_id = await db.create_decision(
        incident_alert_id=d.get("incident_alert_id") or "",
        action=undo,
        target=d["target"],
        duration_seconds=0,
        confidence=1.0,
        severity="low",
        policy_verdict="operator_action",
        policy_reason=f"revert decision #{decision_id}: {reason} ({label})",
        policy_checks=[],
        status="executed",
        proposed_by=label,
    )
    await db.set_decided_by(undo_id, label)
    return {"decision_id": decision_id, "status": "reverted", "undo_decision_id": undo_id,
            "result": result, "decided_by": label}


# ------------------------------------------------------------ isolation


class IsolateInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    agent_id: str = Field(pattern=r"^\d{3,5}$")
    incident_alert_id: str = Field(default="", max_length=200)
    duration_seconds: int | None = Field(default=None, ge=60, le=86400)
    reason: str = Field(min_length=8, max_length=500)


@router.get("/api/v1/containment/policy")
async def isolation_policy() -> dict:
    pol = defense.isolation_policy()
    return {
        **{k: sorted(v) if isinstance(v, set) else v for k, v in pol.items()},
        "wazuh_api_configured": bool(settings.wazuh_api_url),
    }


@router.post("/api/v1/containment/isolate")
async def request_isolation(body: IsolateInput, p: identity.Principal = Depends(require_responder)) -> dict:
    """Create an isolation request; it runs only after a second person approves."""
    if not p.named:
        raise HTTPException(403, "host isolation needs a named account (not the break-glass key)")
    target = defense.AGENT_PREFIX + body.agent_id
    try:
        defense.isolation_target(target)
    except ValueError as exc:
        raise HTTPException(403, str(exc)) from exc
    pol = defense.isolation_policy()
    seconds = min(body.duration_seconds or pol["default_seconds"], pol["max_seconds"])
    decision_id = await db.create_decision(
        incident_alert_id=body.incident_alert_id,
        action="isolate_host",
        target=target,
        duration_seconds=seconds,
        confidence=1.0,
        severity="high",
        policy_verdict="two_person_approval_required",
        policy_reason=f"host isolation requested by {p.username}: {body.reason}",
        policy_checks=[
            {"check": "agent_in_allowlist", "ok": True},
            {"check": "agent_not_protected", "ok": True},
            {"check": "duration_within_max", "ok": True, "seconds": seconds, "max": pol["max_seconds"]},
        ],
        status=AWAITING,
        proposed_by=identity.auth_label(),
        required_approvals=pol["required_approvals"],
        approvals=[_approval(p)],
    )
    return {
        "decision_id": decision_id,
        "status": AWAITING,
        "approvals": 1,
        "required": pol["required_approvals"],
        "detail": "a second, different named account must approve before anything runs",
    }


class ReleaseInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    agent_id: str = Field(pattern=r"^\d{3,5}$")
    reason: str = Field(min_length=3, max_length=300)


@router.post("/api/v1/containment/release")
async def release_isolation(body: ReleaseInput, p: identity.Principal = Depends(require_responder)) -> dict:
    """End an isolation early (restoring is the safe direction: one responder)."""
    target = defense.AGENT_PREFIX + wazuh_client.agent_id(body.agent_id)
    label = identity.auth_label()
    decision_id = await db.create_decision(
        incident_alert_id="",
        action="release_host",
        target=target,
        duration_seconds=0,
        confidence=1.0,
        severity="low",
        policy_verdict="operator_action",
        policy_reason=f"{body.reason} ({label})",
        policy_checks=[],
        status="executing",
        proposed_by=label,
    )
    result = await defense.execute("release_host", target, 0, justification=body.reason)
    await db.update_decision_status(decision_id, "executed" if result.get("ok") else "failed", result=str(result))
    await db.set_decided_by(decision_id, label)
    return {"decision_id": decision_id, "result": result, "decided_by": label}
