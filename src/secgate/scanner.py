"""File discovery and scanner dispatch."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .actions import scan_workflow
from .deps import scan_package_json, scan_pyproject, scan_requirements
from .finding import Finding
from .ignore import is_ignored
from .locks import compare_snapshots, snapshot_package_lock
from .secrets import scan_file

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "dist", "build",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next",
    ".nuxt", "coverage", ".tox", "target",
}
SKIP_SUFFIXES = {
    ".pyc", ".pyo", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".whl", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
    ".exe", ".dll", ".so", ".dylib", ".lockb", ".db", ".sqlite",
}


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0

    def counts(self) -> dict[str, int]:
        counts = {"error": 0, "warning": 0, "info": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    @property
    def max_severity(self) -> str:
        order = {"info": 0, "warning": 1, "error": 2}
        return max((f.severity for f in self.findings), key=lambda s: order[s], default="info") if self.findings else "none"


def _is_workflow(path: Path) -> bool:
    parts = {part.lower() for part in path.parts}
    return ".github" in parts and "workflows" in parts and path.suffix.lower() in (".yml", ".yaml")


def _classify(path: Path) -> str:
    name = path.name.lower()
    if _is_workflow(path):
        return "workflow"
    if name == "package.json":
        return "package-json"
    if name.startswith("requirements") and name.endswith(".txt"):
        return "requirements"
    if name == "pyproject.toml":
        return "pyproject"
    if name == "package-lock.json":
        return "lock"
    return "text"


def staged_files(cwd: Path | None = None) -> list[Path]:
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return []
    root = cwd or Path.cwd()
    return [root / line.strip() for line in result.stdout.splitlines() if line.strip()]


def collect_files(paths: list[str], use_staged: bool = False) -> list[Path]:
    if use_staged:
        candidates = staged_files()
    else:
        candidates = []
        for raw in paths or ["."]:
            path = Path(raw)
            if path.is_file():
                candidates.append(path)
            elif path.is_dir():
                for child in path.rglob("*"):
                    if not child.is_file() or child.is_symlink():
                        continue
                    if any(part in SKIP_DIRS for part in child.parts):
                        continue
                    if child.suffix.lower() in SKIP_SUFFIXES:
                        continue
                    candidates.append(child)
    unique: dict[str, Path] = {}
    for candidate in candidates:
        if not candidate.is_file():
            continue
        key = str(candidate.resolve())
        unique.setdefault(key, candidate)
    return sorted(unique.values(), key=lambda p: p.as_posix())


def scan_files(
    files: list[Path],
    ignore_patterns: list[str] | None = None,
    lock_baseline: dict | None = None,
) -> ScanReport:
    report = ScanReport()
    patterns = ignore_patterns or []
    lock_file: Path | None = None
    for path in files:
        posix = path.as_posix()
        if is_ignored(posix, patterns):
            continue
        kind = _classify(path)
        if kind == "lock":
            lock_file = path
            continue
        try:
            if kind == "workflow":
                findings = scan_workflow(path)
            elif kind == "package-json":
                findings = scan_package_json(path)
            elif kind == "requirements":
                findings = scan_requirements(path)
            elif kind == "pyproject":
                findings = scan_pyproject(path)
            else:
                findings = scan_file(path)
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        report.files_scanned += 1
        report.findings.extend(findings)

    if lock_baseline is not None and lock_file is not None:
        try:
            current = snapshot_package_lock(lock_file)
        except (OSError, ValueError):
            current = {}
        report.findings.extend(
            compare_snapshots(
                {str(k): str(v) for k, v in lock_baseline.get("packages", {}).items()},
                current,
                lock_file.as_posix(),
            )
        )

    report.findings.sort()
    return report
