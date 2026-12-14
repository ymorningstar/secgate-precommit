"""GitHub Actions hardening audit."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from .finding import Finding

_SHA = re.compile(r"^[0-9a-f]{40}$")
_INJECTION = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|head_commit|commits|discussion)"
    r"[^}]*\}\}"
)
_PR_HEAD_REF = re.compile(r"github\.(?:event\.pull_request\.head|head_ref)")


def _find_line(lines: list[str], needle: str) -> int:
    for index, line in enumerate(lines, start=1):
        if needle and needle in line:
            return index
    return 1


def scan_workflow(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    display = path.as_posix()
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [Finding(display, 1, "ACT000", "warning", f"workflow YAML does not parse: {exc}")]
    if not isinstance(document, dict):
        return []

    findings: list[Finding] = []
    triggers = document.get("on") or document.get(True) or {}
    if isinstance(triggers, str):
        triggers = {triggers: {}}
    elif isinstance(triggers, list):
        triggers = {item: {} for item in triggers}
    prt = "pull_request_target" in triggers

    top_permissions = document.get("permissions")
    if top_permissions is None:
        findings.append(
            Finding(display, 1, "ACT001", "warning",
                    "workflow does not declare 'permissions' (defaults may be broader than needed)")
        )
    elif top_permissions == "write-all":
        findings.append(
            Finding(display, _find_line(lines, "write-all"), "ACT002", "error",
                    "workflow grants 'permissions: write-all'")
        )

    jobs = document.get("jobs") or {}
    if not isinstance(jobs, dict):
        return findings
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_permissions = job.get("permissions")
        if job_permissions == "write-all":
            findings.append(
                Finding(display, _find_line(lines, "write-all"), "ACT002", "error",
                        f"job '{job_name}' grants 'permissions: write-all'")
            )
        if job.get("secrets") == "inherit" or (
            isinstance(job.get("secrets"), dict) and job["secrets"].get("inherit") is True
        ):
            findings.append(
                Finding(display, _find_line(lines, "inherit"), "ACT005", "warning",
                        f"job '{job_name}' inherits all caller secrets")
            )
        steps = job.get("steps") or []
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            if isinstance(uses, str):
                if uses.startswith("./") or uses.startswith(".\\"):
                    pass
                elif uses.startswith("docker://"):
                    image = uses[len("docker://"):]
                    if "@sha256:" not in image:
                        findings.append(
                            Finding(display, _find_line(lines, uses), "ACT003", "warning",
                                    f"docker action '{uses[:60]}' is not pinned by digest")
                        )
                elif "@" in uses:
                    ref = uses.rsplit("@", 1)[1]
                    if not _SHA.match(ref):
                        findings.append(
                            Finding(display, _find_line(lines, uses), "ACT003", "warning",
                                    f"action '{uses}' is not pinned to a commit SHA")
                        )
                else:
                    findings.append(
                        Finding(display, _find_line(lines, f"uses: {uses}"), "ACT003", "warning",
                                f"action '{uses}' has no ref at all (floating)")
                    )
            if prt and isinstance(uses, str) and uses.startswith("actions/checkout"):
                with_block = step.get("with") or {}
                ref = str(with_block.get("ref", "")) if isinstance(with_block, dict) else ""
                if _PR_HEAD_REF.search(ref):
                    findings.append(
                        Finding(display, _find_line(lines, "ref:"), "ACT004", "error",
                                "pull_request_target workflow checks out untrusted PR head code (pwn-request)")
                    )
            run = step.get("run")
            if isinstance(run, str) and _INJECTION.search(run):
                findings.append(
                    Finding(display, _find_line(lines, "run:"), "ACT006", "warning",
                            "untrusted github.event data is interpolated inside 'run' (script injection)")
                )
    return findings
