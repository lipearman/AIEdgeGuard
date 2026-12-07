"""Minimal Wazuh manager API client: run the EdgeGuard isolation active response.

Only two calls: authenticate, then PUT /active-response for ONE agent. The
script `edgeguard-isolate` must be installed on that agent (see
edge-guard/containment/). Unconfigured = NotConfigured, so callers fail closed.
"""

import re

import httpx

from app.config import settings

COMMAND = "!edgeguard-isolate"  # "!" = run the script by name, no ossec.conf <command> needed


class NotConfigured(RuntimeError):
    pass


def agent_id(value: str) -> str:
    value = str(value or "").strip()
    if not re.fullmatch(r"\d{3,5}", value):
        raise ValueError("Wazuh agent id must be 3-5 digits, e.g. 001")
    return value


async def run_isolation(agent: str, action: str, seconds: int = 0, reason: str = "") -> dict:
    """action = isolate | release. Returns the manager's summary for the agent."""
    if action not in ("isolate", "release"):
        raise ValueError("action must be isolate or release")
    agent = agent_id(agent)
    if not (settings.wazuh_api_url and settings.wazuh_api_user and settings.wazuh_api_password):
        raise NotConfigured("Wazuh API not configured (WAZUH_API_URL/USER/PASSWORD)")
    base = settings.wazuh_api_url.rstrip("/")
    async with httpx.AsyncClient(verify=settings.wazuh_api_verify_tls, timeout=20) as client:
        auth = await client.post(
            f"{base}/security/user/authenticate",
            auth=(settings.wazuh_api_user, settings.wazuh_api_password),
        )
        auth.raise_for_status()
        token = auth.json()["data"]["token"]
        args = [action, str(int(seconds))] if action == "isolate" else [action]
        response = await client.put(
            f"{base}/active-response",
            params={"agents_list": agent},
            headers={"Authorization": f"Bearer {token}"},
            json={
                "command": COMMAND,
                "arguments": args,
                "alert": {"data": {"edgeguard": {"action": action, "reason": reason[:200]}}},
            },
        )
        response.raise_for_status()
        data = response.json().get("data", {})
    if data.get("total_failed_items"):
        raise RuntimeError(f"Wazuh refused the active response: {data.get('failed_items')}")
    return {"affected": data.get("affected_items", []), "agent": agent, "action": action}
