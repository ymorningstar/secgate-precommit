"""Finding model shared by every scanner."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {"info": 0, "warning": 1, "error": 2}


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int
    rule_id: str
    severity: str  # info | warning | error
    message: str
    evidence: str = ""
    suppressed: bool = False

    def as_dict(self) -> dict:
        data = {
            "rule": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "message": self.message,
        }
        if self.evidence:
            data["evidence"] = self.evidence
        if self.suppressed:
            data["suppressed"] = True
        return data


def fingerprint(finding: Finding) -> str:
    """Stable identity for baselines: line numbers shift, findings should not."""
    return f"{finding.rule_id}|{finding.path}|{finding.message}"


def mask(value: str, keep_front: int = 4, keep_back: int = 2) -> str:
    """Mask a secret for safe display in logs and tickets."""
    if len(value) <= keep_front + keep_back:
        return "*" * len(value)
    return f"{value[:keep_front]}...{value[-keep_back:]}"


def inline_ignored(line: str) -> bool:
    lowered = line.lower()
    return "secgate:ignore" in lowered
