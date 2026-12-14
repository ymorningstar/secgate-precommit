import json

from secgate.cli import main


def test_baseline_workflow(examples_dir, tmp_path, capsys):
    baseline = tmp_path / "secgate-baseline.json"
    code = main(["scan", str(examples_dir), "--write-baseline", str(baseline)])
    assert code == 0
    capsys.readouterr()
    entries = json.loads(baseline.read_text(encoding="utf-8"))["suppressions"]
    assert entries

    code = main(["scan", str(examples_dir), "--baseline", str(baseline), "--format", "json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["suppressed"] == len(entries)


def test_baseline_does_not_hide_new_findings(examples_dir, tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    main(["scan", str(examples_dir / "requirements.txt"), "--write-baseline", str(baseline)])
    capsys.readouterr()
    # New malicious file is not in the baseline and must still fail.
    new_file = tmp_path / "leak.py"
    new_file.write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    code = main(["scan", str(new_file), "--baseline", str(baseline)])
    assert code == 1


def test_default_secgateignore_is_discovered(tmp_path, capsys, monkeypatch):
    (tmp_path / ".secgateignore").write_text("leak.py\n", encoding="utf-8")
    (tmp_path / "leak.py").write_text('key = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(["scan", ".", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"] == []
