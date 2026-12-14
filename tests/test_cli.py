import json
import subprocess
from pathlib import Path

from secgate.cli import HOOK_MARKER, main


def test_cli_scan_examples_json(examples_dir, capsys):
    code = main(["scan", str(examples_dir / "config-with-secrets.py"), "--format", "json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["error"] >= 1
    rules = {f["rule"] for f in payload["findings"]}
    assert "SEC001" in rules


def test_cli_fail_on_never(examples_dir, capsys):
    code = main(["scan", str(examples_dir / "config-with-secrets.py"), "--fail-on", "never"])
    assert code == 0
    capsys.readouterr()


def test_cli_sarif(examples_dir, capsys):
    code = main(["scan", str(examples_dir), "--format", "sarif"])
    assert code == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"]


def test_cli_clean_file(tmp_path, capsys):
    clean = tmp_path / "app.py"
    clean.write_text("print('hello world')\n", encoding="utf-8")
    assert main(["scan", str(clean)]) == 0
    assert "summary: 0 error(s)" in capsys.readouterr().out


def test_install_hook_and_refuse_overwrite(tmp_path, capsys):
    hook = tmp_path / "pre-commit"
    assert main(["install-hook", "--hook-path", str(hook)]) == 0
    content = hook.read_text(encoding="utf-8")
    assert HOOK_MARKER in content
    assert "secgate scan --staged" in content
    capsys.readouterr()

    assert main(["install-hook", "--hook-path", str(hook)]) == 0  # ours: idempotent
    capsys.readouterr()

    foreign = tmp_path / "foreign-hook"
    foreign.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    assert main(["install-hook", "--hook-path", str(foreign)]) == 2
    assert "use --force" in capsys.readouterr().err
    assert main(["install-hook", "--hook-path", str(foreign), "--force"]) == 0


def test_lock_snapshot_and_drift(tmp_path, capsys):
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}),
        encoding="utf-8",
    )
    snapshot = tmp_path / "snapshot.json"
    assert main(["lock-snapshot", str(lock), "--out", str(snapshot)]) == 0
    assert snapshot.exists()
    capsys.readouterr()

    lock.write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.1"}}}),
        encoding="utf-8",
    )
    code = main(["scan", str(lock), "--lock-baseline", str(snapshot), "--format", "json"])
    payload = json.loads(capsys.readouterr().out)
    assert any(f["rule"] == "LOCK001" for f in payload["findings"])
    assert code == 0  # drift is a warning, fail-on error


def test_staged_scan_in_git_repo(tmp_path, capsys):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    secret = tmp_path / "config.py"
    secret.write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    subprocess.run(["git", "add", "config.py"], cwd=tmp_path, check=True)
    import os

    old = Path.cwd()
    os.chdir(tmp_path)
    try:
        code = main(["scan", "--staged", "--format", "json"])
    finally:
        os.chdir(old)
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert any(f["rule"] == "SEC001" for f in payload["findings"])
