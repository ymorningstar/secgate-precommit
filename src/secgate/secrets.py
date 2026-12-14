"""Entropy-based secret scanner with high-confidence token formats."""

from __future__ import annotations

import math
import re
from pathlib import Path

from .finding import Finding, inline_ignored, mask

MAX_BYTES = 1_000_000

PLACEHOLDERS = (
    "changeme",
    "change_me",
    "example",
    "placeholder",
    "your_",
    "your-",
    "xxxx",
    "****",
    "dummy",
    "sample",
    "test_key",
    "fake",
    "not_a_real",
    "notreal",
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


_TOKEN_RULES: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "SEC001",
        "error",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "AWS access key id",
    ),
    (
        "SEC002",
        "error",
        re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----"),
        "private key material",
    ),
    (
        "SEC003",
        "error",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        "GitHub token",
    ),
    (
        "SEC004",
        "error",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "Slack token",
    ),
    (
        "SEC005",
        "error",
        re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b"),
        "Stripe live secret key",
    ),
    (
        "SEC006",
        "warning",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        "Google API key",
    ),
    (
        "SEC007",
        "warning",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "JWT token",
    ),
    (
        "SEC008",
        "warning",
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
        "Slack webhook URL",
    ),
]

_ASSIGNMENT = re.compile(
    r"""(?ix)
    \b(api[_-]?key|secret|token|password|passwd|client[_-]?secret|access[_-]?key|auth[_-]?token)\b
    \s*[:=]\s*
    ['"`]?
    (?P<value>[A-Za-z0-9_\-+/=.]{12,})
    ['"`]?
    """
)
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# Git commit SHAs and SHA-256 checksums are not secrets; 32-hex values are
# ambiguous (MD5 checksum or API key) and stay flagged.
_HASHES = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_URL_CREDENTIALS = re.compile(r"://[^/\s:@]{2,}:[^/\s:@]{3,}@")

ENTROPY_THRESHOLD = 3.2


def _is_placeholder(value: str, context: str) -> bool:
    lowered = value.lower()
    context = context.lower()
    if any(token in lowered for token in PLACEHOLDERS) or any(token in context for token in PLACEHOLDERS):
        return True
    if any(marker in value for marker in ("${", "{{", "os.environ", "process.env", "<", ">")):
        return True
    if len(set(value)) <= 3:
        return True
    return False


def scan_text(text: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if inline_ignored(line):
            continue
        emitted: set[str] = set()
        for rule_id, severity, pattern, description in _TOKEN_RULES:
            for match in pattern.finditer(line):
                if rule_id in emitted:
                    continue
                emitted.add(rule_id)
                findings.append(
                    Finding(
                        path=path,
                        line=number,
                        rule_id=rule_id,
                        severity=severity,
                        message=f"possible {description} committed in source",
                        evidence=mask(match.group(0)),
                    )
                )
        for match in _ASSIGNMENT.finditer(line):
            value = match.group("value")
            if _UUID.match(value) or _HASHES.match(value):
                continue
            if _is_placeholder(value, match.group(0)):
                continue
            if shannon_entropy(value) < ENTROPY_THRESHOLD:
                continue
            if "SEC009" in emitted:
                continue
            emitted.add("SEC009")
            findings.append(
                Finding(
                    path=path,
                    line=number,
                    rule_id="SEC009",
                    severity="warning",
                    message=f"high-entropy value assigned to {match.group(1)} (possible secret)",
                    evidence=mask(value),
                )
            )
        if _URL_CREDENTIALS.search(line):
            findings.append(
                Finding(
                    path=path,
                    line=number,
                    rule_id="SEC010",
                    severity="warning",
                    message="credentials embedded in a URL",
                    evidence="<redacted-url-credentials>",
                )
            )
    return findings


def is_binary(path: Path) -> bool:
    try:
        chunk = path.read_bytes()[:8192]
    except OSError:
        return True
    return b"\x00" in chunk


def scan_file(path: Path) -> list[Finding]:
    try:
        if path.stat().st_size > MAX_BYTES or is_binary(path):
            return []
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_text(text, path.as_posix())
