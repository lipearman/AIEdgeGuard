"""Shared by the scanner scripts: write findings and run status to the spool.

The API reads this folder read-only. Standard library only.
"""

import json
import os
from datetime import UTC, datetime
from pathlib import Path

SPOOL = Path(os.environ.get("EDGEGUARD_FINDINGS", Path.home() / "aiedge-sensors/data/findings"))


def now() -> str:
    return datetime.now(UTC).isoformat()


def emit(tool, severity, title, asset, fingerprint, evidence, cves=()):
    """Append one finding. A fingerprint seen before is ignored by the API."""
    record = {
        "tool": tool,
        "timestamp": now(),
        "severity": severity,
        "title": title[:200],
        "asset": asset[:120],
        "fingerprint": fingerprint[:300],
        "cves": sorted(set(cves))[:40],
        "evidence": evidence,
    }
    path = SPOOL / f"{tool}.jsonl"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    path.chmod(0o644)  # the API reads it as another user, whatever our umask


def status(tool, ok, detail):
    path = SPOOL / f"{tool}.status.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"timestamp": now(), "ok": bool(ok), "detail": detail[:200]}))
    temporary.chmod(0o644)
    temporary.replace(path)
