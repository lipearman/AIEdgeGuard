"""Findings of the security tools: Falco, YARA, Nuclei, Trivy and Semgrep.

The tools write JSON lines into the read-only sensor spool (docs/security-tools.md).
This module only translates and ranks them with fixed rules; it runs no tool and
changes no enforcement. No finding carries an attacker IP, so none can be blocked
automatically.
"""

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

from app.config import settings
from app.integrations import db

KINDS = {
    "falco": "runtime",
    "yara": "malware",
    "nuclei": "web_scan",
    "trivy": "vulnerability",
    "semgrep": "code",
}
SEVERITIES = ("low", "medium", "high", "critical")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
# Falco priorities below Notice describe normal activity and are not ingested.
_FALCO = {
    "emergency": "critical",
    "alert": "critical",
    "critical": "critical",
    "error": "high",
    "warning": "high",
    "notice": "medium",
}


def _text(value, limit=200) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:limit]


def _digest(*parts) -> str:
    return hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()[:24]


def _incident(tool, severity, title, asset, timestamp, evidence, digest) -> dict:
    return {
        "alert_id": f"{tool}-{digest}",
        "source": tool,
        "kind": KINDS[tool],
        "severity": severity,
        "reason": f"{title} · {asset}" if asset else title,
        "source_ip": "",  # never invent an attacker
        # "title" goes to the model without the asset name (see worker._compact_evidence).
        "event": {
            "timestamp": timestamp,
            "title": title,
            "asset": asset,
            "evidence": evidence,
        },
    }


def normalize_falco(raw: dict) -> dict | None:
    severity = _FALCO.get(str(raw.get("priority") or "").lower())
    rule = _text(raw.get("rule"))
    if not severity or not rule:
        return None
    fields = raw.get("output_fields") or {}
    container = _text(fields.get("container.name"), 120)
    if container in ("", "<NA>", "host"):
        container = "host"
    timestamp = _text(raw.get("time"), 64)
    # Falco reports nanoseconds; datetime.fromisoformat() accepts them truncated.
    timestamp = re.sub(r"(\.\d{6})\d+", r"\1", timestamp)
    process = _text(fields.get("proc.name"), 80)
    evidence = {
        "tool": "Falco runtime monitoring",
        "rule": rule,
        "priority": _text(raw.get("priority"), 20),
        "tags": [_text(t, 60) for t in (raw.get("tags") or [])[:10]],
        "process": process,
        "parent_process": _text(fields.get("proc.pname"), 80),
        "command": _text(fields.get("proc.cmdline"), 300),
        "file": _text(fields.get("fd.name"), 200),
        "user": _text(fields.get("user.name"), 60),
        "image": _text(fields.get("container.image.repository"), 120),
        "in_container": container != "host",
    }
    # A noisy process repeats: keep one incident per rule, container, process and hour.
    digest = _digest(rule, container, process, timestamp[:13])
    return _incident("falco", severity, rule, container, timestamp, evidence, digest)


def normalize_finding(raw: dict) -> dict | None:
    tool = raw.get("tool")
    severity = raw.get("severity")
    title = _text(raw.get("title"))
    fingerprint = _text(raw.get("fingerprint"), 300)
    if tool not in KINDS or tool == "falco" or severity not in SEVERITIES:
        return None
    if not title or not fingerprint:
        return None
    evidence = raw.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    if len(json.dumps(evidence, ensure_ascii=False)) > 8000:
        evidence = {"note": "Evidence too large; open the tool's own report"}
    evidence["cves"] = [
        c for c in (raw.get("cves") or []) if isinstance(c, str) and _CVE.match(c)
    ][:40]
    return _incident(
        tool,
        severity,
        title,
        _text(raw.get("asset"), 120),
        _text(raw.get("timestamp"), 64),
        evidence,
        _digest(tool, fingerprint),
    )


async def prioritize(incident: dict) -> dict:
    """A CVE that is exploited in the wild (CISA KEV) outranks every other score."""
    evidence = incident["event"]["evidence"]
    cves = evidence.get("cves") or []
    if not cves:
        return incident
    known = await db.known_exploited(cves)
    evidence["known_exploited"] = known
    if known and incident["source"] in ("trivy", "nuclei"):
        incident["severity"] = "critical"
    return incident


def inputs() -> list[tuple[str, Path]]:
    root = Path(settings.sensor_directory)
    return [("falco", root / "falco" / "events.jsonl")] + [
        (tool, root / "findings" / f"{tool}.jsonl") for tool in KINDS if tool != "falco"
    ]


async def incident_from(raw, source: str) -> dict | None:
    if not isinstance(raw, dict):
        return None
    if source == "falco":
        return normalize_falco(raw)
    if raw.get("tool") != source:
        return None
    incident = normalize_finding(raw)
    return await prioritize(incident) if incident else None


def pipeline_test(now) -> dict:
    """Latest result of the daily whole-pipeline test (scanners/pipeline_test.py)."""
    path = Path(settings.sensor_directory) / "findings" / "pipeline.status.json"
    try:
        data = json.loads(path.read_text())
        age = (now - datetime.fromisoformat(data["timestamp"])).total_seconds()
        # A failure stays a failure however old; an old pass proves nothing about today.
        state = "failed" if data.get("ok") is not True else "passed" if -30 <= age < 93600 else "stale"
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        data, state = {}, "not_run"
    return {"state": state, "detail": _text(data.get("detail"), 200), "last_run": data.get("timestamp")}


def status(now) -> dict:
    """Last successful run per tool, as each script reports it."""
    limits = {"falco": 300, "yara": 300, "trivy": 93600, "nuclei": 691200, "semgrep": None}
    result = {}
    for tool, limit in limits.items():
        path = Path(settings.sensor_directory) / "findings" / f"{tool}.status.json"
        try:
            data = json.loads(path.read_text())
            age = (now - datetime.fromisoformat(data["timestamp"])).total_seconds()
            fresh = bool(data.get("ok")) and -30 <= age and (limit is None or age < limit)
        except (OSError, ValueError, KeyError, TypeError):
            data, fresh = {}, False
        result[tool] = {
            "kind": KINDS[tool],
            "state": "online" if fresh else "stale" if data else "not_connected",
            "detail": _text(data.get("detail"), 200),
            "last_run": data.get("timestamp"),
        }
    return result
