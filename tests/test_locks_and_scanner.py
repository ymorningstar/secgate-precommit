import json

from secgate.locks import compare_snapshots, snapshot_package_lock
from secgate.scanner import ScanReport, collect_files, scan_files


def test_snapshot_v3(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo"},
                    "node_modules/express": {"version": "4.19.2"},
                    "node_modules/lodash": {"version": "4.17.21"},
                },
            }
        ),
        encoding="utf-8",
    )
    snapshot = snapshot_package_lock(lock)
    assert snapshot == {"express": "4.19.2", "lodash": "4.17.21"}


def test_snapshot_v1(tmp_path):
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps({"dependencies": {"a": {"version": "1.0.0"}, "b": {"version": "2.0.0"}}}),
        encoding="utf-8",
    )
    assert snapshot_package_lock(lock) == {"a": "1.0.0", "b": "2.0.0"}


def test_compare_snapshots():
    findings = compare_snapshots({"a": "1.0.0", "b": "1.0.0"}, {"a": "1.0.1", "c": "3.0.0"})
    rules = {f.rule_id for f in findings}
    assert rules == {"LOCK001", "LOCK002", "LOCK003"}


def test_collect_files_skips_vendor_dirs(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("print('hi')", encoding="utf-8")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text("x", encoding="utf-8")
    files = collect_files([str(tmp_path)])
    names = {f.name for f in files}
    assert "app.py" in names
    assert "index.js" not in names


def test_scan_files_dispatch(tmp_path):
    workflow_dir = tmp_path / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    (workflow_dir / "ci.yml").write_text(
        "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: x\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    report = scan_files(collect_files([str(tmp_path)]))
    rules = {f.rule_id for f in report.findings}
    assert "ACT002" in rules and "SEC001" in rules
    assert report.files_scanned >= 2


def test_scan_report_counts():
    report = ScanReport()
    assert report.counts() == {"error": 0, "warning": 0, "info": 0}
    assert report.max_severity == "none"
