"""Decision loop — converts analyzed incidents into policy-gated decisions.

Flow per newly-analyzed incident:
  Analysis Agent proposal (recommended_action)
    -> cooldown lookup (db.count_recent_blocks on the resolved target)
    -> decision.evaluate()  (deterministic Policy Engine)
    -> INSERT decisions row:
         verdict=approve  + defense_auto_execute -> status=auto_execute -> executed
         verdict=approve  + dry-run mode         -> status=pending_approval
         verdict=pending_approval (incl. cooldown) -> status=pending_approval
         verdict=deny                            -> status=rejected
"""

import asyncio
import sys
import time

from app.agents import decision, defense
from app.config import settings
from app.integrations import db

ENFORCING_ACTIONS = ("temporary_ip_block", "rate_limit")
AUTO_LABEL = "auto (policy L1)"


RECENT_HOURS = 24
FULL_EVERY = 3600  # seconds; also the first tick, for anything left from a longer stop


async def decide_pending_once(hours: int | None = None) -> int:
    pending = await db.list_analyzed_without_decision(hours)
    decided = 0
    # cooldown window is policy-owned; read it once per tick
    policy = decision.load_policy()
    cooldown_seconds = int((policy.get("defaults") or {}).get("cooldown_seconds") or 1800)
    known_days = int((policy.get("auto_guard") or {}).get("known_user_window_days") or 7)
    for inc in pending:
        analysis = inc["analysis"] or {}
        proposal = analysis.get("recommended_action") or {}
        target = decision.resolve_target(proposal, inc["source_ip"] or "")
        # the cooldown counts every earlier enforcement on this target: a block
        # may be softened to a rate limit below, and an operator's undo
        # ("reverted") must not be followed by the same action at once
        recent = 0
        known = 0
        if target:
            for each in ENFORCING_ACTIONS:
                recent += await db.count_recent_blocks(target, cooldown_seconds, action=each)
            try:
                known = await db.count_known_user_hits(target, known_days)
            except Exception as exc:  # no history = no automatic action
                sys.stderr.write(f"[decider] known-user lookup failed: {exc}\n")
                known = None
        d = decision.evaluate(
            proposal=proposal,
            attack_type=analysis.get("attack_type") or "",
            confidence=float(analysis.get("confidence") or 0),
            severity=inc["severity"] or "medium",
            source_ip=inc["source_ip"] or "",
            recent_same_target=recent,
            needs_human_review=bool(analysis.get("needs_human_review", True)),
            prompt_injection_suspected=bool(
                analysis.get("prompt_injection_suspected", False)
            ),
            known_user_hits=known,
            country=inc.get("country") or "",
            unsupported_claims=[
                str(c.get("value"))
                for c in (analysis.get("grounding") or {}).get("unsupported") or []
            ],
        )
        if d.verdict == "approve" and settings.defense_auto_execute:
            status = "auto_execute"
        elif d.verdict == "deny":
            status = "rejected"
        else:
            status = "pending_approval"

        decision_id = await db.create_decision(
            incident_alert_id=inc["alert_id"],
            action=d.action,
            target=d.target,
            duration_seconds=d.duration_seconds,
            confidence=float(analysis.get("confidence") or 0),
            severity=inc["severity"] or "medium",
            policy_verdict=d.verdict,
            policy_reason=d.reason,
            policy_checks=d.checks,
            status=status,
        )
        decided += 1
        sys.stderr.write(
            f"[decider] {inc['alert_id']} -> decision #{decision_id} "
            f"({d.verdict}/{status}): {d.action} {d.target} — {d.reason}\n"
        )

        # L1 auto-execution ONLY when explicitly enabled AND policy approved
        if status == "auto_execute":
            await db.set_decided_by(decision_id, AUTO_LABEL)
            result = await defense.execute_stored(
                decision_id, expected_status="auto_execute"
            )
            sys.stderr.write(
                f"[decider] decision #{decision_id} AUTO-EXECUTED: {result}\n"
            )
    return decided


async def run() -> None:
    interval = 30
    sys.stderr.write("[decider] started, evaluating every 30s\n")
    last_full = None
    while True:
        try:
            now = time.monotonic()
            if last_full is None or now - last_full >= FULL_EVERY:
                await decide_pending_once()
                last_full = now
            else:
                await decide_pending_once(RECENT_HOURS)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write(f"[decider] failed: {exc}\n")
        await asyncio.sleep(interval)
