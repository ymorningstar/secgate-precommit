"""pre-commit-framework entry point: scan the filenames passed by pre-commit."""

from __future__ import annotations

import sys
from pathlib import Path

from .scanner import ScanReport, scan_files


def main(argv: list[str]) -> int:
    files = [Path(raw) for raw in argv if Path(raw).exists()]
    report = scan_files(files)
    for finding in report.findings:
        if finding.severity in ("error", "warning"):
            evidence = f" ({finding.evidence})" if finding.evidence else ""
            print(f"{finding.severity.upper():<7} {finding.path}:{finding.line} [{finding.rule_id}] {finding.message}{evidence}")
    return 1 if any(f.severity in ("error", "warning") for f in report.findings) else 0


def entrypoint() -> None:  # pragma: no cover - console script shim
    raise SystemExit(main(sys.argv[1:]))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv[1:]))
