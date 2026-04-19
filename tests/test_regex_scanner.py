from __future__ import annotations

from app.analyzer.regex_scanner import load_rules, mask, scan_text


def test_mask_short_value():
    assert mask("abc") == "***"
    assert mask("abcdef") == "******"


def test_mask_long_value_preserves_prefix_and_suffix():
    masked = mask("AKIAIOSFODNN7EXAMPLE")  # 20 chars
    assert masked.startswith("AKIA")
    assert masked.endswith("LE")
    assert masked.count("*") == 14
    assert len(masked) == 20


def test_mask_handles_none():
    assert mask(None) == ""


def test_aws_access_key_detected():
    rules = load_rules()
    cands = scan_text(
        "const key = 'AKIAIOSFODNN7EXAMPLE';",
        "src/config.js",
        rules,
    )
    aws_hits = [c for c in cands if c.rule_id == "aws_access_key"]
    assert len(aws_hits) == 1
    assert aws_hits[0].value == "AKIAIOSFODNN7EXAMPLE"
    assert aws_hits[0].masked_value.startswith("AKIA")
    assert aws_hits[0].file_path == "src/config.js"
    assert aws_hits[0].line_number == 1


def test_jwt_detected():
    rules = load_rules()
    sample = (
        "Authorization: Bearer "
        "eyJhbGciOiJIUzI1NiJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    cands = scan_text(sample, "auth.txt", rules)
    assert any(c.rule_id == "jwt_token" for c in cands)


def test_korean_phone_detected():
    rules = load_rules()
    cands = scan_text("contact: 010-1234-5678 더 텍스트", "user.json", rules)
    assert any(c.rule_id == "kr_mobile_phone" for c in cands)


def test_no_false_positive_on_plain_prose():
    rules = load_rules()
    cands = scan_text(
        "This is just prose, nothing sensitive.",
        "README.md",
        rules,
    )
    assert all(c.rule_id != "aws_access_key" for c in cands)
    assert all(c.rule_id != "private_key_pem" for c in cands)


def test_pem_header_detected():
    rules = load_rules()
    cands = scan_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...",
        "id_rsa",
        rules,
    )
    assert any(c.rule_id == "private_key_pem" for c in cands)


def test_context_is_included_and_bounded():
    rules = load_rules()
    text = "\n".join(f"line{i}" for i in range(50)) + "\nAKIAIOSFODNN7EXAMPLE\nmore"
    cands = scan_text(text, "f.txt", rules)
    aws = [c for c in cands if c.rule_id == "aws_access_key"]
    assert aws and aws[0].context
    assert len(aws[0].context) <= 1000
