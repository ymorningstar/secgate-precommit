"""Lockfile snapshotting and drift reporting (dependency-confusion detection)."""

from __future__ import annotations

import json
from pathlib import Path

from .finding import Finding


def snapshot_package_lock(path: Path) -> dict[str, str]:
    """Extract resolved package versions from package-lock.json (v1, v2, v3)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    versions: dict[str, str] = {}
    packages = data.get("packages") or {}
    for key, meta in packages.items():
        if not isinstance(meta, dict) or not meta.get("version"):
            continue
        if "node_modules/" in key:
            name = key.split("node_modules/", 1)[1]
            versions[name] = str(meta["version"])
    for name, meta in (data.get("dependencies") or {}).items():
        if isinstance(meta, dict) and meta.get("version"):
            versions.setdefault(name, str(meta["version"]))
    return versions


def compare_snapshots(
    baseline: dict[str, str], current: dict[str, str], path: str = "package-lock.json"
) -> list[Finding]:
    findings: list[Finding] = []
    for name in sorted(set(baseline) & set(current)):
        if baseline[name] != current[name]:
            findings.append(
                Finding(path, 1, "LOCK001", "warning",
                        f"lockfile resolution changed for '{name}': {baseline[name]} -> {current[name]}")
            )
    for name in sorted(set(current) - set(baseline)):
        findings.append(Finding(path, 1, "LOCK002", "info", f"new lockfile package '{name}'"))
    for name in sorted(set(baseline) - set(current)):
        findings.append(Finding(path, 1, "LOCK003", "info", f"lockfile package removed '{name}'"))
    return findings
