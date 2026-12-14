import pytest

from secgate.deps import (
    edit_distance,
    scan_package_json,
    scan_pyproject,
    scan_requirements,
    typosquat,
)


def test_edit_distance_transposition():
    assert edit_distance("reqeusts", "requests") == 1
    assert edit_distance("lodahs", "lodash") == 1
    assert edit_distance("express", "express") == 0
    assert edit_distance("totallydifferent", "express") > 1


def test_typosquat_detection():
    assert typosquat("reqeusts", "pypi") == "requests"
    assert typosquat("lodahs", "npm") == "lodash"
    assert typosquat("requests", "pypi") is None
    assert typosquat("my-company-utils", "npm") is None
    assert typosquat("ab", "npm") is None


def test_package_json_findings(examples_dir):
    findings = scan_package_json(examples_dir / "package.json")
    rules = {f.rule_id for f in findings}
    assert "DEP001" in rules  # left-pad '*'
    assert "DEP003" in rules  # lodahs
    assert "DEP004" in rules  # git dependency
    assert any(f.message.startswith("dependency 'lodahs'") for f in findings)


def test_requirements_findings(examples_dir):
    findings = scan_requirements(examples_dir / "requirements.txt")
    messages = " ".join(f.message for f in findings)
    assert "reqeusts" in messages
    assert "flask" in messages  # unpinned
    assert not any("requests==" in f.message for f in findings)  # exact pin is clean


def test_pyproject_findings(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        """
[project]
name = "demo"
version = "0.1.0"
dependencies = [
  "requests==2.32.3",
  "flask>=3",
  "z3-solver==4.13.0",
]
""",
        encoding="utf-8",
    )
    findings = scan_pyproject(path)
    assert any(f.rule_id == "DEP002" and "flask" in f.message for f in findings)
    assert not any("requests" in f.message for f in findings)


@pytest.mark.parametrize("bad", ["*", "latest", "git+https://x/y.git"])
def test_bad_specs(bad, tmp_path):
    path = tmp_path / "package.json"
    path.write_text(f'{{"dependencies": {{"somepkg": "{bad}"}}}}', encoding="utf-8")
    assert scan_package_json(path)
