"""Smoke / unit tests for Phase 3 analyzer + output modules."""
from __future__ import annotations

from pathlib import Path

import pytest


def test_url_extractor_supports_tuple_input():
    from app.analyzer.url_extractor import extract_indicators
    out = extract_indicators([
        ("AndroidManifest.xml", "deep link to https://example.com/foo and bar@baz.io"),
        ("dex://strings", "GET https://api.example.com/v1/x then 10.0.0.1 alone"),
    ])
    urls = {u["value"] for u in out["urls"]}
    assert "https://example.com/foo" in urls
    assert "https://api.example.com/v1/x" in urls
    emails = {e["value"] for e in out["emails"]}
    assert "bar@baz.io" in emails
    ips = {i["value"] for i in out["ips"]}
    assert "10.0.0.1" in ips
    # Source labels preserved
    sources_for_first_url = next(
        u["sources"] for u in out["urls"] if u["value"] == "https://example.com/foo"
    )
    assert "AndroidManifest.xml" in sources_for_first_url


def test_url_extractor_flat_string_input_still_works():
    from app.analyzer.url_extractor import extract_indicators
    out = extract_indicators(["see https://x.test/y", "private 192.168.1.1"])
    assert any(u["value"] == "https://x.test/y" for u in out["urls"])
    private = [i for i in out["ips"] if i["value"] == "192.168.1.1"]
    assert private and private[0]["private"] is True


def test_perm_code_mapping_detects_overprivileging():
    from app.analyzer.perm_code_mapping import map as perm_map
    declared = [
        "android.permission.READ_CONTACTS",   # declared, used in dex
        "android.permission.SEND_SMS",        # declared, NOT used → overprivileged
    ]
    dex = [
        "Landroid/provider/ContactsContract$Contacts;",
        "some/unrelated/Class;",
    ]
    out = perm_map(declared, dex)
    assert "android.permission.READ_CONTACTS" in out["mapped_used"]
    assert "android.permission.SEND_SMS" in out["declared_unused"]


def test_perm_code_mapping_detects_used_undeclared():
    from app.analyzer.perm_code_mapping import map as perm_map
    declared: list[str] = []
    dex = ["Landroid/telephony/SmsManager;", "sendTextMessage"]
    out = perm_map(declared, dex)
    used_perms = {u["permission"] for u in out["used_undeclared"]}
    assert "android.permission.SEND_SMS" in used_perms


def test_scoring_aggregate_basic():
    from app.analyzer.scoring import aggregate

    class FakeScan:
        manifest_security = [
            {"rule": "manifest_debuggable", "severity": "high",
             "title": "android:debuggable=true", "cwe": "CWE-489"},
        ]
        structural_findings = [
            {"title": "Insecure SSL trust manager", "severity": "critical",
             "cwe": "CWE-295", "category": "network"},
        ]
        sensitive_apis: list = []
        ats_analysis: dict = {}
        binary_security: dict = {}
        network_security_config: dict = {}
        code_sast: dict = {"findings": [
            {"id": "android_md5", "severity": "warning",
             "message": "MD5 hash", "cwe": "CWE-327", "files": {"a.java": "10"}},
        ]}

    out = aggregate(FakeScan())
    assert out["finding_count"] == 3
    assert out["severity_counts"]["high"] >= 1
    assert out["severity_counts"]["critical"] >= 1
    assert out["composite_score"] < 100
    # M3 (network) should fire from the structural finding "Insecure SSL"
    assert out["owasp_mobile"]["M3"] >= 1
    # M5 (crypto) should fire from MD5
    assert out["owasp_mobile"]["M5"] >= 1


def test_strings_xml_finds_suspicious_keys(tmp_path: Path):
    from app.analyzer.strings_xml import analyze
    res_dir = tmp_path / "res" / "values"
    res_dir.mkdir(parents=True)
    (res_dir / "strings.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<resources>'
        '  <string name="app_name">Demo</string>'
        '  <string name="firebase_api_key">AIzaSyXXXX</string>'
        '  <string name="oauth_access_token">tok-12345</string>'
        '</resources>',
        encoding="utf-8",
    )
    out = analyze(tmp_path)
    keys = {s["key"] for s in out["suspicious_keys"]}
    assert "firebase_api_key" in keys
    assert "oauth_access_token" in keys
    assert out["total_strings"] == 3


def test_dependencies_parse_gradle():
    from app.analyzer.dependencies import parse_gradle
    text = """
dependencies {
    implementation 'com.squareup.okhttp3:okhttp:4.12.0'
    implementation "com.google.firebase:firebase-analytics:21.5.0"
    testImplementation 'junit:junit:4.13.2'
}
"""
    deps = parse_gradle(text)
    coords = {f"{d['group']}:{d['artifact']}:{d['version']}" for d in deps}
    assert "com.squareup.okhttp3:okhttp:4.12.0" in coords
    assert "com.google.firebase:firebase-analytics:21.5.0" in coords
    assert "junit:junit:4.13.2" in coords


def test_dependencies_parse_podfile():
    from app.analyzer.dependencies import parse_podfile
    text = """
target 'MyApp' do
  pod 'Alamofire', '~> 5.6'
  pod 'SwiftLint'
end
"""
    deps = parse_podfile(text)
    names = {d["name"] for d in deps}
    assert {"Alamofire", "SwiftLint"} <= names


def test_trackers_load_and_detect_known_signature():
    from app.analyzer import trackers
    hits = trackers.detect([
        "Lcom/google/android/gms/ads/MobileAds;",
        "io.sentry.Sentry",
    ])
    ids = {h["id"] for h in hits}
    assert "google_admob" in ids
    assert "sentry" in ids


def test_sarif_render_minimal_shape():
    from app.output import sarif

    class FakeScan:
        id = 1
        sha256 = "deadbeef"
        package_name = "com.example"
        platform = "android"
        manifest_security = [
            {"rule": "manifest_debuggable", "severity": "high",
             "title": "Debuggable", "description": "x", "cwe": "CWE-489"},
        ]
        structural_findings: list = []
        sensitive_apis: list = []
        ats_analysis: dict = {}
        binary_security: dict = {}
        network_security_config: dict = {}
        code_sast: dict = {"findings": []}
        confirmed_secrets: list = []

    out = sarif.render(FakeScan())
    assert out["version"] == "2.1.0"
    assert out["runs"][0]["tool"]["driver"]["name"] == "apka"
    assert any(r["ruleId"] == "manifest_debuggable" for r in out["runs"][0]["results"])


def test_csv_export_emits_rows():
    from app.output import csv_export

    class FakeScan:
        manifest_security = [
            {"rule": "manifest_debuggable", "severity": "high",
             "title": "Debuggable", "description": "x", "cwe": "CWE-489"}
        ]
        structural_findings: list = []
        sensitive_apis: list = []
        network_security_config: dict = {}
        ats_analysis: dict = {}
        binary_security: dict = {}
        code_sast: dict = {"findings": []}
        confirmed_secrets: list = []

    body = csv_export.render(FakeScan())
    assert "manifest_security" in body
    assert "manifest_debuggable" in body
    assert body.count("\n") >= 2  # header + at least one row


def test_markdown_export_renders():
    from app.output import markdown_export
    from datetime import datetime

    class _PlatformLike:
        value = "android"

    class _StatusLike:
        value = "completed"

    class FakeScan:
        id = 99
        sha256 = "abc"
        size_bytes = 1024 * 1024
        app_name = "Demo"
        package_name = "com.example"
        version = "1.0"
        platform = _PlatformLike()
        status = _StatusLike()
        created_at = datetime(2025, 1, 1)
        completed_at = datetime(2025, 1, 1)
        llm_summary = "summary"
        structural_findings = []
        confirmed_secrets = []
        manifest_security = []
        permissions = []
        code_sast = {"findings": [], "files_scanned": 0}
        trackers = []
        sensitive_apis = []
        binary_security = {}
        ats_analysis = {}
        network_indicators = {}
        llm_metadata = {"calls": 0}

    out = markdown_export.render(FakeScan())
    assert "# APK/IPA Analyzer Report — Scan #99" in out
    assert "summary" in out
