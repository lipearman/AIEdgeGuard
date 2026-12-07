"""Defense executor — the ONLY component allowed to touch enforcement.

Restricted verb set (per LACD architecture — the LLM never talks here):
  1. temporary_ip_block  -> CrowdSec decision (auto-expires by duration)
  2. remove_ip_block     -> delete CrowdSec decisions for an IP
  3. rate_limit          -> gateway throttle for an IP (Redis key with TTL,
                            enforced by edge-guard/throttle via forwardAuth)
  4. remove_rate_limit   -> delete the throttle for an IP
  5. isolate_host        -> Wazuh active response on ONE allowlisted agent:
                            only the manager stays reachable, auto-restore at TTL
  6. release_host        -> end that isolation early

Every call is audit-logged by the caller (decisions table). The executor
does not decide anything — it executes what the Policy Engine approved.
Rate-limit parameters (requests/s, burst) and the isolation allowlist are
policy-owned (policy.yaml); the allowlist is re-checked here at execution.
"""

import ipaddress
import math
import sys

from app.agents import decision
from app.integrations import crowdsec_client, db, throttle_store, wazuh_client

MAX_SECONDS = 86400
AGENT_PREFIX = "wazuh-agent:"


def isolation_policy() -> dict:
    """host_isolation from policy.yaml with safe defaults (nothing allowed)."""
    spec = decision.load_policy().get("host_isolation") or {}
    as_ids = lambda v: {str(x).strip() for x in (v or []) if str(x).strip()}
    try:
        max_s = max(60, min(int(spec.get("max_seconds", 3600)), MAX_SECONDS))
        default_s = max(60, min(int(spec.get("default_seconds", 900)), max_s))
        approvals = max(2, int(spec.get("required_approvals", 2)))
    except (TypeError, ValueError):
        max_s, default_s, approvals = 3600, 900, 2
    return {
        "allowed_agents": as_ids(spec.get("allowed_agents")),
        "protected_agents": as_ids(spec.get("protected_agents")) | {"000"},
        "default_seconds": default_s,
        "max_seconds": max_s,
        "required_approvals": approvals,  # never below 2
    }


def isolation_target(target: str) -> str:
    """'wazuh-agent:002' -> '002' if policy allows isolating it, else ValueError."""
    raw = str(target or "")
    if not raw.startswith(AGENT_PREFIX):
        raise ValueError("isolation target must be wazuh-agent:<id>")
    agent = wazuh_client.agent_id(raw[len(AGENT_PREFIX):])
    policy = isolation_policy()
    if agent in policy["protected_agents"]:
        raise ValueError(f"agent {agent} is protected by policy and can never be isolated")
    if agent not in policy["allowed_agents"]:
        raise ValueError(f"agent {agent} is not in policy host_isolation.allowed_agents")
    return agent


def _target_ip(target: str) -> str:
    try:
        return str(ipaddress.ip_address(str(target or "").strip()))
    except ValueError:
        return ""


def rate_limit_params() -> tuple[float, int]:
    """(requests_per_second, burst) from policy.yaml, clamped to sane bounds."""
    spec = decision.load_policy().get("rate_limit") or {}
    try:
        rps = float(spec.get("requests_per_second", 2))
        burst = int(spec.get("burst", 10))
    except (TypeError, ValueError):
        rps, burst = 2.0, 10
    if not math.isfinite(rps) or rps <= 0:
        rps = 2.0
    return min(rps, 1000.0), max(1, min(burst, 10000))


async def execute_stored(
    decision_id: int, expected_status: str = "pending_approval"
) -> dict:
    """Claim a proposal atomically, so concurrent approvals cannot execute twice.

    A network failure may mean CrowdSec accepted the ban but its reply was lost.
    Preserve that uncertainty for reconciliation; never retry it automatically.
    """
    claimed = await db.update_decision_status(
        decision_id, "executing", expected_status=expected_status
    )
    if not claimed:
        raise ValueError("decision is no longer available for execution")
    try:
        d = await db.get_decision(decision_id)
        result = await execute(
            d["action"],
            d["target"],
            d["duration_seconds"],
            justification=f"approved decision #{decision_id}: {d['policy_reason']}",
        )
    except Exception as exc:
        await db.update_decision_status(
            decision_id, "execution_unknown", result=str(exc)
        )
        raise
    await db.update_decision_status(
        decision_id, "executed" if result.get("ok") else "failed", result=str(result)
    )
    return result


async def execute(
    action: str, target: str, duration_seconds: int, justification: str
) -> dict:
    """Execute one approved action. Returns {ok, detail}."""
    if action == "temporary_ip_block":
        if not target:
            return {"ok": False, "detail": "no target IP"}
        try:
            target = str(ipaddress.ip_address(target))
        except ValueError:
            return {"ok": False, "detail": "invalid target IP"}
        seconds = max(1, min(int(duration_seconds or 900), 86400))
        await crowdsec_client.add_decision(
            ip=target,
            duration_seconds=seconds,
            reason=f"edgeguard-ai: {justification}"[:120],
        )
        sys.stderr.write(
            f"[defense] BANNED {target} for {seconds}s — {justification}\n"
        )
        return {
            "ok": True,
            "detail": f"crowdsec decision added: {target} for {seconds}s",
        }

    if action == "remove_ip_block":
        if not target:
            return {"ok": False, "detail": "no target IP"}
        await crowdsec_client.remove_decisions_for_ip(target)
        sys.stderr.write(f"[defense] UNBANNED {target}\n")
        return {"ok": True, "detail": f"crowdsec decisions removed for {target}"}

    if action == "rate_limit":
        ip = _target_ip(target)
        if not ip:
            return {"ok": False, "detail": "invalid target IP" if target else "no target IP"}
        seconds = max(1, min(int(duration_seconds or 900), MAX_SECONDS))
        rps, burst = rate_limit_params()
        await throttle_store.set_throttle(
            ip, seconds, rps, burst, reason=f"edgeguard-ai: {justification}"
        )
        sys.stderr.write(
            f"[defense] RATE-LIMITED {ip} to {rps:g} req/s (burst {burst}) "
            f"for {seconds}s — {justification}\n"
        )
        return {
            "ok": True,
            "detail": f"gateway throttle set: {ip} {rps:g} req/s burst {burst} for {seconds}s",
        }

    if action == "remove_rate_limit":
        ip = _target_ip(target)
        if not ip:
            return {"ok": False, "detail": "invalid target IP" if target else "no target IP"}
        removed = await throttle_store.remove_throttle(ip)
        sys.stderr.write(f"[defense] RATE-LIMIT REMOVED {ip} ({removed} key)\n")
        return {"ok": True, "detail": f"gateway throttle removed for {ip} ({removed} active)"}

    if action in ("isolate_host", "release_host"):
        try:
            if action == "isolate_host":
                agent = isolation_target(target)
            else:  # releasing is always allowed for a well-formed agent id
                raw = str(target or "")
                if not raw.startswith(AGENT_PREFIX):
                    raise ValueError("release target must be wazuh-agent:<id>")
                agent = wazuh_client.agent_id(raw[len(AGENT_PREFIX):])
        except ValueError as exc:
            return {"ok": False, "detail": str(exc)}
        policy = isolation_policy()
        seconds = max(60, min(int(duration_seconds or policy["default_seconds"]), policy["max_seconds"]))
        verb = "isolate" if action == "isolate_host" else "release"
        try:
            out = await wazuh_client.run_isolation(agent, verb, seconds, reason=justification)
        except wazuh_client.NotConfigured as exc:
            return {"ok": False, "detail": str(exc)}
        sys.stderr.write(f"[defense] HOST {verb.upper()} agent {agent} ({seconds}s) — {justification}\n")
        when = f" for {seconds}s (agent restores itself at TTL)" if verb == "isolate" else ""
        return {"ok": True, "detail": f"wazuh active response sent: {verb} agent {agent}{when}", "wazuh": out}

    return {"ok": False, "detail": f"unsupported action '{action}'"}
