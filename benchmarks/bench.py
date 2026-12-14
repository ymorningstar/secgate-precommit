"""Measured scan throughput on a synthetic repository."""

from __future__ import annotations

import json
import platform
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secgate.scanner import collect_files, scan_files

FILES = 300
LINES_PER_FILE = 120


def synthetic_file(index: int) -> str:
    lines = [f"# module {index}: generated source file for scan benchmarking"]
    for line_no in range(LINES_PER_FILE):
        lines.append(f'VALUE_{line_no} = "ordinary configuration value {line_no} for module {index}"')
    if index % 50 == 0:
        lines.append('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')
    if index % 37 == 0:
        lines.append('api_key = "f3a9c81be2d74a0e9c6b5d4f3a2e1b0c"')
    return "\n".join(lines)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        for index in range(FILES):
            (root / "src" / f"module_{index:03d}.py").write_text(synthetic_file(index), encoding="utf-8")
        (root / "package.json").write_text(
            json.dumps({"dependencies": {"express": "4.19.2", "lodahs": "^4.17.21"}}), encoding="utf-8"
        )

        files = collect_files([str(root)])
        start = time.perf_counter()
        report = scan_files(files)
        elapsed = (time.perf_counter() - start) * 1000

        findings = len(report.findings)
        per_file = elapsed / max(report.files_scanned, 1)
        print(
            json.dumps(
                {
                    "files": report.files_scanned,
                    "findings": findings,
                    "total_ms": round(elapsed, 1),
                    "ms_per_file": round(per_file, 3),
                    "files_per_second": round(report.files_scanned / (elapsed / 1000), 1),
                    "environment": f"Python {platform.python_version()} | {platform.system()} {platform.release()}",
                },
                indent=2,
            )
        )
        out = ROOT / "benchmarks" / "RESULTS.md"
        out.write_text(
            "# Measured benchmarks\n\n"
            f"Environment: Python {platform.python_version()} | {platform.system()} {platform.release()}\n\n"
            f"Measured on {time.strftime('%Y-%m-%d')} by `benchmarks/bench.py` over a synthetic repository "
            f"({FILES} files x ~{LINES_PER_FILE} lines).\n\n"
            "| metric | value |\n| --- | --- |\n"
            f"| files scanned | {report.files_scanned} |\n"
            f"| findings | {findings} |\n"
            f"| total wall clock | {elapsed:.1f} ms |\n"
            f"| per file | {per_file:.3f} ms |\n"
            f"| throughput | {report.files_scanned / (elapsed / 1000):.0f} files/s |\n",
            encoding="utf-8",
        )
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
