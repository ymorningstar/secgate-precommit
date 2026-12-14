"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

import dataclasses

from . import __version__
from .finding import SEVERITY_ORDER, fingerprint
from .ignore import load_patterns
from .locks import snapshot_package_lock
from .sarif import build_sarif
from .scanner import ScanReport, collect_files, scan_files

HOOK_MARKER = "# managed by secgate-precommit"


def _render_text(report: ScanReport, fail_on: str) -> str:
    lines = [f"secgate {__version__} - {report.files_scanned} file(s) scanned"]
    for finding in report.findings:
        evidence = f" ({finding.evidence})" if finding.evidence else ""
        tag = "SUPPR" if finding.suppressed else finding.severity.upper()
        lines.append(
            f"{tag:<7} {finding.path}:{finding.line} [{finding.rule_id}] {finding.message}{evidence}"
        )
    counts = report.counts()
    suppressed = sum(1 for f in report.findings if f.suppressed)
    lines.append(
        f"summary: {counts['error']} error(s), {counts['warning']} warning(s), {counts['info']} info, "
        f"{suppressed} suppressed (fail-on: {fail_on})"
    )
    return "\n".join(lines)


def _threshold_met(report: ScanReport, fail_on: str) -> bool:
    if fail_on == "never":
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(
        SEVERITY_ORDER[f.severity] >= threshold for f in report.findings if not f.suppressed
    )


def _apply_baseline(report: ScanReport, entries: list[dict]) -> int:
    known = {entry.get("fingerprint") for entry in entries if entry.get("fingerprint")}
    suppressed = 0
    updated = []
    for finding in report.findings:
        if fingerprint(finding) in known:
            updated.append(dataclasses.replace(finding, suppressed=True))
            suppressed += 1
        else:
            updated.append(finding)
    report.findings = updated
    return suppressed


def _cmd_scan(args: argparse.Namespace) -> int:
    try:
        ignore_file = args.ignore_file
        if ignore_file is None and Path(".secgateignore").is_file():
            ignore_file = ".secgateignore"
        patterns = load_patterns(ignore_file)
        baseline = None
        if args.lock_baseline:
            baseline = json.loads(Path(args.lock_baseline).read_text(encoding="utf-8"))
        files = collect_files(args.paths, use_staged=args.staged)
        if not files:
            print("secgate: no files to scan", file=sys.stderr)
        report = scan_files(files, patterns, lock_baseline=baseline)
        if args.baseline:
            entries = json.loads(Path(args.baseline).read_text(encoding="utf-8")).get("suppressions", [])
            _apply_baseline(report, entries)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.write_baseline:
        entries = [
            {
                "fingerprint": fingerprint(f),
                "rule": f.rule_id,
                "path": f.path,
                "message": f.message,
                "reason": "accepted risk (baseline)",
            }
            for f in report.findings
            if not f.suppressed
        ]
        Path(args.write_baseline).write_text(json.dumps({"suppressions": entries}, indent=2), encoding="utf-8")
        print(f"baseline written: {args.write_baseline} ({len(entries)} entries)")
        return 0

    if args.format == "json":
        counts = report.counts()
        suppressed_count = sum(1 for f in report.findings if f.suppressed)
        print(
            json.dumps(
                {
                    "tool": "secgate-precommit",
                    "version": __version__,
                    "scanned_files": report.files_scanned,
                    "summary": {**counts, "suppressed": suppressed_count},
                    "findings": [f.as_dict() for f in report.findings],
                },
                indent=2,
            )
        )
    elif args.format == "sarif":
        print(json.dumps(build_sarif(report.findings), indent=2))
    else:
        print(_render_text(report, args.fail_on))

    return 1 if _threshold_met(report, args.fail_on) else 0


def _git_dir() -> Path | None:
    result = subprocess.run(["git", "rev-parse", "--git-dir"], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        return None
    return Path(result.stdout.strip())


def _cmd_install_hook(args: argparse.Namespace) -> int:
    git_dir = Path(args.hook_path).parent if args.hook_path else None
    if git_dir is None:
        found = _git_dir()
        if found is None:
            print("error: not inside a git repository (pass --hook-path to override)", file=sys.stderr)
            return 2
        git_dir = found
    hook = Path(args.hook_path) if args.hook_path else git_dir / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    if hook.exists():
        content = hook.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER not in content and not args.force:
            print(f"error: {hook} exists and was not created by secgate (use --force)", file=sys.stderr)
            return 2
    script = (
        "#!/bin/sh\n"
        f"{HOOK_MARKER}\n"
        f"exec secgate scan --staged --fail-on {args.fail_on}\n"
    )
    hook.write_text(script, encoding="utf-8", newline="\n")
    try:
        os.chmod(hook, 0o755)
    except OSError:
        pass
    print(f"installed pre-commit hook: {hook}")
    return 0


def _cmd_lock_snapshot(args: argparse.Namespace) -> int:
    source = Path(args.package_lock)
    if not source.exists():
        print(f"error: {source} not found", file=sys.stderr)
        return 2
    try:
        snapshot = snapshot_package_lock(source)
    except (OSError, ValueError) as exc:
        print(f"error: cannot parse {source}: {exc}", file=sys.stderr)
        return 2
    payload = {"source": str(source), "packages": snapshot}
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"wrote lock snapshot: {args.out} ({len(snapshot)} packages)")
    else:
        print(json.dumps(payload, indent=2))
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secgate",
        description="Deterministic pre-push supply-chain gate: secrets, dependencies, typosquats, and Actions hardening.",
    )
    parser.add_argument("--version", action="version", version=f"secgate {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan files or directories")
    scan.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    scan.add_argument("--staged", action="store_true", help="scan only git staged files")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--fail-on", choices=["error", "warning", "never"], default="error")
    scan.add_argument("--ignore-file", help="fnmatch ignore patterns, one per line (defaults to ./.secgateignore)")
    scan.add_argument("--lock-baseline", help="previous lock snapshot JSON for drift detection")
    scan.add_argument("--baseline", help="accepted-risk baseline JSON (suppresses matching findings)")
    scan.add_argument("--write-baseline", help="write current findings to this baseline and exit 0")

    hook = sub.add_parser("install-hook", help="install a git pre-commit hook")
    hook.add_argument("--hook-path", help="explicit hook path")
    hook.add_argument("--fail-on", choices=["error", "warning"], default="error")
    hook.add_argument("--force", action="store_true", help="overwrite a foreign hook")

    snap = sub.add_parser("lock-snapshot", help="snapshot package-lock.json resolutions")
    snap.add_argument("package_lock", nargs="?", default="package-lock.json")
    snap.add_argument("--out", help="write JSON snapshot to this file")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "install-hook":
        return _cmd_install_hook(args)
    if args.command == "lock-snapshot":
        return _cmd_lock_snapshot(args)
    parser.print_help()
    return 0


def entrypoint() -> None:  # pragma: no cover - console script shim
    raise SystemExit(main())


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
