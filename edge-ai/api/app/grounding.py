"""Does the AI's answer only cite things that were in the evidence it was given?

A model can write a fluent explanation around an address, a CVE or a URL that is
nowhere in the alert. This compares the concrete identifiers in its answer with
the exact text it was sent. Pure code, no second model call.

It proves that a cited identifier exists in the evidence, not that the conclusion
drawn from it is right: a wrong attack type built on real identifiers passes.
"""

import ipaddress
import re

from app.redaction import _IPV4, _IPV6

_CVE = re.compile(r"(?<![\w-])CVE-\d{4}-\d{4,7}(?!\d)", re.IGNORECASE)
# Absolute URL or file path. Not the "/" of "and/or", "http://" or a closing tag.
_PATH = re.compile(r"(?<![\w.<:/%-])/[\w.%~+-][\w.%~+/-]*")
# Signature and rule ids (Suricata 2013031, CRS 942100). Shorter numbers are counts.
_RULE_ID = re.compile(r"(?<![\w.:/-])\d{6,8}(?![\w:/-]|\.\d)")

_EVERYWHERE = ("reasoning", "reasoning_th", "remediation", "remediation_th")
MAX_REPORTED = 10


def _ips(text):
    found = {}
    for pattern in (_IPV4, _IPV6):
        for match in pattern.finditer(text):
            try:
                address = ipaddress.ip_address(match.group(0))
            except ValueError:
                continue  # a version number, a time
            found.setdefault(getattr(address, "ipv4_mapped", None) or address, match.group(0))
    return found


def _path_supported(path, evidence):
    # "/api/bot/.../send" shortens a real URL: its parts must appear in order.
    position = 0
    for part in re.split(r"\.{3,}", path):
        part = part.rstrip(".")
        if len(part) < 2:
            continue
        position = evidence.find(part, position)
        if position < 0:
            return False
        position += len(part)
    return True


def _text(value):
    return "\n".join(map(str, value)) if isinstance(value, list) else str(value or "")


def check(answer: dict, evidence: str) -> dict:
    """Identifiers in `answer` that `evidence` (the prompt as sent) never contained.

    Paths and rule ids are checked in the English reasoning only: remediation
    steps rightly name files to look at, and Thai prose uses "/" between words.
    """
    lowered = evidence.lower()
    known_ips = _ips(evidence)
    known_cves = {m.group(0).upper() for m in _CVE.finditer(evidence)}
    known_ids = set(_RULE_ID.findall(evidence)) | set(re.findall(r"\d{6,8}", evidence))
    checked = set()
    unsupported = {}

    def note(kind, value, supported):
        checked.add((kind, value))
        if not supported:
            unsupported[(kind, value)] = {"kind": kind, "value": value[:120]}

    for field in _EVERYWHERE:
        text = _text(answer.get(field))
        for address in _ips(text):
            note("ip", str(address), address in known_ips)
        for match in _CVE.finditer(text):
            note("cve", match.group(0).upper(), match.group(0).upper() in known_cves)
    reasoning = _text(answer.get("reasoning"))
    for match in _PATH.finditer(reasoning):
        path = match.group(0).rstrip(".")
        note("path", path, _path_supported(path.lower(), lowered))
    for value in _RULE_ID.findall(reasoning):
        note("rule_id", value, value in known_ids)

    return {
        "status": "unsupported" if unsupported else "supported" if checked else "nothing_to_check",
        "checked": len(checked),
        "unsupported_count": len(unsupported),
        "unsupported": list(unsupported.values())[:MAX_REPORTED],
    }
