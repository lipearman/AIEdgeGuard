"""Redaction applied to everything sent to an external LLM provider.

Two layers: raw captures and secret-named fields are dropped from structured
events, then every remaining string is scrubbed by pattern. Redacting twice is
harmless. This reduces exposure; it does not guarantee anonymity, because attack
evidence (URL paths, query text, public source IPs) is kept on purpose.
"""

import ipaddress
import re

from app.config import settings

# Raw captures: high leak risk, little value once the rule/signature is known.
_DROP = re.compile(
    r"^(payload|payload_printable|packet|stream_data|full_log|previous_output|"
    r"previous_log|body|raw_body|post_data|postdata|form|files|"
    r"(http_)?(request|response)_(body|headers)(_printable)?|"
    r"http_(request|response)_body(_printable)?|headers|syscheck_diff|diff|"
    r"content_changes)$",
    re.IGNORECASE,
)
_SECRET = re.compile(
    r"pass(word|wd|phrase)?$|pwd|secret|token|authorization|cookie|session|"
    r"api[_-]?key|private[_-]?key|credential|signature_value|csrf|otp",
    re.IGNORECASE,
)
_IDENTITY = re.compile(
    r"^(user|username|user_name|srcuser|dstuser|src_user|dst_user|login|account|"
    r"logname|[ug]name(_before|_after)?|targetusername|subjectusername|targetdomainname|subjectdomainname|uid|"
    r"hostname|host|computer|workstationname|manager|machine_id|target_host|"
    r"target_fqdn|analyst_hostname_hint_unverified|email|phone|fullname|full_name)$",
    re.IGNORECASE,
)

_TEXT = [
    (re.compile(r"-----BEGIN [^-]+-----.*?(-----END [^-]+-----|$)", re.DOTALL), "[private-key]"),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}(\.[\w-]*)?"), "[token]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{6,}"), r"\1 [token]"),
    (re.compile(r"(?i)\b((?:set-)?cookie|authorization)\s*:\s*[^\r\n\"']+"), r"\1: [redacted]"),
    (re.compile(r"(?i)(://)[^/\s:@\"']+:[^/\s@\"']+@"), r"\1[redacted]@"),
    (
        re.compile(
            r"(?i)([\w-]*(?:password|passwd|pwd|secret|token|session|cookie|csrf|"
            r"credential|api[_-]?key|authorization|access[_-]?key|\botp\b|\bsid\b)[\w-]*"
            r"[\"']?\s*(?:=|:|%3d)\s*)"
            r"(?![\"']?\[)(\"[^\"]*\"|'[^']*'|[^\s,;&\"'}\]]+)"
        ),
        r"\1[redacted]",
    ),
    (re.compile(r"(?i)[\w.+-]+(?:@|%40)[\w-]+(?:\.[\w-]+)+"), "[email]"),
    (re.compile(r"(?i)\b[\w-]+(?:\.[\w-]+)*\.(?:ts\.net|local|lan|internal|home\.arpa)\b"), "[internal-host]"),
    (re.compile(r"(?i)\b((?:user|username|logon account|account name)\s*:\s*\\*)(?!\[)[^\s,;\"']+"), r"\1[user]"),
    (re.compile(r"(?i)(/home/|/Users/|/dav/files/|\\Users\\+)[^/\\\s\"']+"), r"\1[user]"),
    (re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b"), "[mac]"),
    # Opaque mixed letter/digit values: keys, hashes, session ids.
    (re.compile(r"(?<![\w/+-])(?=[\w+/-]*\d)(?=[\w+/-]*[A-Za-z])[A-Za-z0-9_+-]{32,}={0,2}(?![\w+/-])"), "[opaque]"),
]
# Thai ID, card, phone and account numbers. Timestamps and ports are shorter or punctuated.
_DIGITS = re.compile(r"(?<![\w.:-])\+?\d(?:[ -]?\d){8,18}(?![\w.:-])")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
_IPV6 = re.compile(r"(?<![\w:.])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:)[0-9A-Fa-f:]{3,39}(?:\.\d+){0,3}(?![\w:])")


def _own_networks():
    networks = []
    for item in settings.llm_redact_networks.split(","):
        if item.strip():
            networks.append(ipaddress.ip_network(item.strip(), strict=False))
    return networks


def _ip(match):
    text = match.group(0)
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped:
        address = mapped
    if not address.is_global or any(address in n for n in _own_networks()):
        return "[internal-ip]"
    return text


def redact_text(value: str) -> str:
    # One replacement can expose another match; repeat until nothing changes, so
    # a later pass over the finished prompt finds nothing new.
    for _ in range(6):
        result = _redact_once(value)
        if result == value:
            break
        value = result
    return value


def _redact_once(value: str) -> str:
    for pattern, replacement in _TEXT:
        value = pattern.sub(replacement, value)
    value = _IPV4.sub(_ip, value)
    value = _IPV6.sub(_ip, value)
    return _DIGITS.sub("[number]", value)


def redact(value, depth=0):
    """Redact a JSON-like structure. Identifiers the pipeline created are kept."""
    if depth > 12:
        return "[depth limited]"
    if isinstance(value, dict):
        # CrowdSec meta and header lists: {"key"|"name": "cookie", "value": "..."}
        label = value.get("key", value.get("name"))
        if isinstance(label, str) and "value" in value:
            return {
                **{k: redact(v, depth + 1) for k, v in value.items() if k != "value"},
                "value": _field(label, value["value"], depth),
            }
        return {redact_text(str(k)): _field(str(k), v, depth) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v, depth + 1) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact_text(str(value))


def _field(name, value, depth):
    if value in (None, "", [], {}):
        return value
    if _DROP.match(name):
        return "[raw data omitted]"
    if _SECRET.search(name):
        return "[redacted]"
    if _IDENTITY.match(name) and not isinstance(value, (dict, list)):
        return "[identity]"
    if name == "agent" and isinstance(value, dict):
        return {k: v if k == "id" else "[identity]" for k, v in value.items()}
    return redact(value, depth + 1)


def restore_internal_ips(original: str, translated: str) -> str:
    """Put back the internal addresses that redaction hid from the LLM.

    A translation of redacted text says "[internal-ip]" where the original
    named one of our own hosts. When the counts match, fill them back in, in
    order; otherwise leave the placeholder rather than guess.
    """
    hidden = [
        m.group(0)
        for pattern in (_IPV4, _IPV6)
        for m in pattern.finditer(original or "")
        if _ip(m) == "[internal-ip]"
    ]
    hidden.sort(key=lambda ip: (original or "").find(ip))
    if not hidden or translated.count("[internal-ip]") != len(hidden):
        return translated
    for ip in hidden:
        translated = translated.replace("[internal-ip]", ip, 1)
    return translated
