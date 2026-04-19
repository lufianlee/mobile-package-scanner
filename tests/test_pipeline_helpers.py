from __future__ import annotations

from app.analyzer.pipeline import _cand_to_dict, detect_platform
from app.analyzer.regex_scanner import Candidate
from app.models import Platform

import pytest


def test_detect_platform_apk():
    assert detect_platform("app.apk") == Platform.ANDROID
    assert detect_platform("BUNDLE.XAPK") == Platform.ANDROID


def test_detect_platform_ipa():
    assert detect_platform("app.ipa") == Platform.IOS


def test_detect_platform_rejects_unknown():
    with pytest.raises(ValueError):
        detect_platform("malware.exe")


def test_cand_to_dict_strips_raw_value_and_context():
    c = Candidate(
        rule_id="aws_access_key",
        category="aws_key",
        description="AWS key",
        severity="high",
        value="AKIAIOSFODNN7EXAMPLE",
        masked_value="AKIA**************LE",
        file_path="src/config.js",
        line_number=12,
        context="const key = '...';",
    )
    d = _cand_to_dict(c)
    assert "value" not in d
    assert "context" not in d
    assert d["masked_value"] == "AKIA**************LE"
    assert d["file_path"] == "src/config.js"
    assert d["line_number"] == 12
