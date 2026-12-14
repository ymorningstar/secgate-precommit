from pathlib import Path

from secgate.secrets import ENTROPY_THRESHOLD, scan_text, shannon_entropy


def test_entropy_math():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert abs(shannon_entropy("ab") - 1.0) < 1e-9
    assert shannon_entropy("aB3$xY9!qZ7") > ENTROPY_THRESHOLD


def test_aws_key_detected():
    findings = scan_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"', "x.py")
    assert [f.rule_id for f in findings] == ["SEC001"]
    assert "..." in findings[0].evidence
    assert "AKIAIOSFODNN7EXAMPLE" not in findings[0].evidence


def test_private_key_block_detected():
    findings = scan_text("-----BEGIN OPENSSH PRIVATE KEY-----", "id.key")
    assert any(f.rule_id == "SEC002" and f.severity == "error" for f in findings)


def test_github_and_slack_and_stripe_tokens():
    text = "\n".join(
        [
            'token = "ghp_' + "a" * 36 + '"',
            "slack = xoxb-" + "123456789012-abcdefghijkl",
            'stripe = "sk_live_' + "a1B2" * 6 + '"',
        ]
    )
    rules = {f.rule_id for f in scan_text(text, "x.txt")}
    assert {"SEC003", "SEC004", "SEC005"} <= rules


def test_high_entropy_assignment_flagged():
    findings = scan_text('api_key = "f3a9c81be2d74a0e9c6b5d4f3a2e1b0c"', "x.py")
    assert any(f.rule_id == "SEC009" for f in findings)


def test_placeholders_not_flagged():
    for value in ("changeme", "your_api_key_here", "${API_KEY}", "os.environ['KEY']"):
        findings = scan_text(f'api_key = "{value}"', "x.py")
        assert not any(f.rule_id == "SEC009" for f in findings), value


def test_uuid_not_flagged():
    findings = scan_text('token = "123e4567-e89b-12d3-a456-426614174000"', "x.py")
    assert not any(f.rule_id == "SEC009" for f in findings)


def test_hashes_not_flagged_as_secrets():
    sha1 = "a" * 40
    sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    findings = scan_text(f'commit = "{sha1}"\nchecksum = "{sha256}"', "x.py")
    assert not any(f.rule_id == "SEC009" for f in findings)


def test_inline_ignore():
    findings = scan_text('x = "AKIAIOSFODNN7EXAMPLE"  # secgate:ignore', "x.py")
    assert findings == []


def test_url_credentials():
    findings = scan_text("DATABASE_URL = postgres://admin:p4ssw0rd@db:5432/x", "x.py")
    assert any(f.rule_id == "SEC010" for f in findings)


def test_binary_file_skipped(tmp_path: Path):
    from secgate.secrets import scan_file

    binary = tmp_path / "blob.bin"
    binary.write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE\x00")
    assert scan_file(binary) == []
