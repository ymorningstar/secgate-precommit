"""SARIF 2.1.0 rendering."""

from __future__ import annotations

from . import __version__
from .finding import Finding


def build_sarif(findings: list[Finding]) -> dict:
    findings = [f for f in findings if not f.suppressed]
    rules: dict[str, dict] = {}
    for finding in findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.message},
            },
        )
    results = []
    for finding in findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": {"error": "error", "warning": "warning", "info": "note"}[finding.severity],
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {"startLine": max(finding.line, 1)},
                        }
                    }
                ],
                "properties": {"evidence": finding.evidence} if finding.evidence else {},
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secgate-precommit",
                        "version": __version__,
                        "informationUri": "https://github.com/ymorningstar/secgate-precommit",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
