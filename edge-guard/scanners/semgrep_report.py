"""Turn Semgrep's JSON (stdin) into EdgeGuard findings. Source lines are not sent."""

import json
import sys

from common import emit, status

LEVEL = {"ERROR": "high", "WARNING": "medium"}
data = json.load(sys.stdin)
for r in data["results"]:
    extra = r["extra"]
    rule = r["check_id"].split(".")[-1]
    path = r["path"].replace("\\", "/")
    emit(
        "semgrep",
        LEVEL.get(extra["severity"], "low"),
        f"{rule} in {path.rsplit('/', 1)[-1]}",
        "AIEdgeGuard source",
        f"{rule}|{path}|{extra.get('fingerprint', r['start']['line'])}",
        {
            "tool": "Semgrep source code scan",
            "rule": rule,
            "location": f"{path}:{r['start']['line']}",
            "message": extra["message"][:500],
            "rule_confidence": extra["metadata"].get("confidence"),
        },
    )
status("semgrep", True, f"{len(data['paths']['scanned'])} files checked, {len(data['results'])} findings")
