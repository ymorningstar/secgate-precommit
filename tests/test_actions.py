from secgate.actions import scan_workflow


def test_example_workflow_has_all_vulnerabilities(examples_dir):
    findings = scan_workflow(examples_dir / ".github" / "workflows" / "ci.yml")
    rules = {f.rule_id for f in findings}
    assert {"ACT002", "ACT003", "ACT004", "ACT006"} <= rules
    assert any(f.severity == "error" for f in findings)


def test_pinned_workflow_is_clean(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_text(
        """
name: safe
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3
      - run: echo hello
""",
        encoding="utf-8",
    )
    findings = scan_workflow(path)
    assert findings == []


def test_missing_permissions_warns(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_text("on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo x\n", encoding="utf-8")
    assert any(f.rule_id == "ACT001" for f in scan_workflow(path))


def test_secrets_inherit_flagged(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_text(
        """
on: push
permissions:
  contents: read
jobs:
  a:
    uses: org/repo/.github/workflows/x.yml@main
    secrets: inherit
""",
        encoding="utf-8",
    )
    assert any(f.rule_id == "ACT005" for f in scan_workflow(path))


def test_docker_digest_required(tmp_path):
    path = tmp_path / "workflow.yml"
    path.write_text(
        """
on: push
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://alpine:3.19
      - uses: docker://alpine@sha256:abc123
""",
        encoding="utf-8",
    )
    findings = [f for f in scan_workflow(path) if f.rule_id == "ACT003"]
    assert len(findings) == 1
