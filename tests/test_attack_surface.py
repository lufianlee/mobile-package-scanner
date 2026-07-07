"""Tests for the attack-surface analyzer.

The attack-surface analyzer consolidates every externally-reachable entry point
of an app (exported components, provider URIs, browsable deep links, custom
permissions) into a single model, classifying *who* can reach each surface and
*how* it could be attacked. These tests drive real manifest XML through the
analyzer and assert concrete, behaviour-level outputs — not smoke checks.
"""
from __future__ import annotations

from lxml import etree

from app.analyzer import attack_surface

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _manifest(inner: str, package: str = "com.example.app") -> etree._Element:
    """Build a manifest XML root the way androguard hands it to analyzers."""
    xml = (
        f'<manifest xmlns:android="{ANDROID_NS}" package="{package}">'
        f"{inner}"
        f"</manifest>"
    )
    return etree.fromstring(xml.encode("utf-8"))


def _by_name(model: dict, name: str) -> dict:
    for ep in model["entry_points"]:
        if ep["name"] == name:
            return ep
    raise AssertionError(f"entry point {name!r} not found in model")


# ---------------------------------------------------------------------------
# Exported vs. internal components
# ---------------------------------------------------------------------------

def test_non_exported_component_is_not_part_of_attack_surface():
    root = _manifest(
        '<application>'
        '  <activity android:name=".Internal" android:exported="false"/>'
        '</application>'
    )
    model = attack_surface.analyze(root, package="com.example.app")
    assert model["entry_points"] == []
    assert model["summary"]["exported_components"] == 0
    assert model["summary"]["total_components"] == 1


def test_activity_with_intent_filter_and_no_flag_is_implicitly_exported():
    root = _manifest(
        '<application>'
        '  <activity android:name=".Launcher">'
        '    <intent-filter>'
        '      <action android:name="android.intent.action.MAIN"/>'
        '      <category android:name="android.intent.category.LAUNCHER"/>'
        '    </intent-filter>'
        '  </activity>'
        '</application>'
    )
    model = attack_surface.analyze(root, package="com.example.app")
    ep = _by_name(model, ".Launcher")
    assert ep["exported"] is True
    assert ep["export_reason"] == "implicit_intent_filter"


def test_explicit_exported_true_without_filter_is_exported():
    root = _manifest(
        '<application>'
        '  <activity android:name=".Deep" android:exported="true"/>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".Deep")
    assert ep["exported"] is True
    assert ep["export_reason"] == "explicit"


# ---------------------------------------------------------------------------
# Reachability / attacker classification
# ---------------------------------------------------------------------------

def test_unprotected_exported_activity_is_reachable_by_any_app():
    root = _manifest(
        '<application>'
        '  <activity android:name=".Open" android:exported="true"/>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".Open")
    assert ep["reachability"] == "any_app"
    assert ep["permission"] is None
    assert "app" in ep["attacker"].lower()


def test_signature_permission_restricts_to_same_signature():
    root = _manifest(
        '<permission android:name="com.example.app.PRIVATE"'
        '            android:protectionLevel="signature"/>'
        '<application>'
        '  <service android:name=".SyncSvc" android:exported="true"'
        '           android:permission="com.example.app.PRIVATE"/>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".SyncSvc")
    assert ep["permission"] == "com.example.app.PRIVATE"
    assert ep["permission_protection"] == "signature"
    assert ep["reachability"] == "same_signature"
    # Signature-gated surfaces are low exposure, not high.
    assert ep["exposure"] in ("low", "info")


def test_normal_protection_permission_is_still_any_app_reachable():
    """A custom permission with protectionLevel=normal can be held by ANY app,
    so it does not meaningfully restrict the surface."""
    root = _manifest(
        '<permission android:name="com.example.app.WEAK"'
        '            android:protectionLevel="normal"/>'
        '<application>'
        '  <receiver android:name=".Rx" android:exported="true"'
        '            android:permission="com.example.app.WEAK">'
        '    <intent-filter>'
        '      <action android:name="com.example.app.PING"/>'
        '    </intent-filter>'
        '  </receiver>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".Rx")
    assert ep["permission_protection"] == "normal"
    assert ep["reachability"] == "any_app"
    # A permission exists but gives no real protection → should be flagged.
    assert any("normal" in rf.lower() or "weak" in rf.lower()
               for rf in ep["risk_factors"])


def test_known_signature_system_permission_is_recognised():
    """A component gated by a platform signature permission (e.g. the one the
    system uses to bind a service) should be recognised as signature-strength
    even though it is not declared in this manifest."""
    root = _manifest(
        '<application>'
        '  <service android:name=".JobSvc" android:exported="true"'
        '           android:permission="android.permission.BIND_JOB_SERVICE"/>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".JobSvc")
    assert ep["permission_protection"] == "signature"
    assert ep["reachability"] == "same_signature"


# ---------------------------------------------------------------------------
# Intent-filter detail extraction
# ---------------------------------------------------------------------------

def test_intent_filter_actions_categories_and_data_are_captured():
    root = _manifest(
        '<application>'
        '  <activity android:name=".View" android:exported="true">'
        '    <intent-filter android:autoVerify="true">'
        '      <action android:name="android.intent.action.VIEW"/>'
        '      <category android:name="android.intent.category.BROWSABLE"/>'
        '      <category android:name="android.intent.category.DEFAULT"/>'
        '      <data android:scheme="https" android:host="app.example.com"'
        '            android:pathPrefix="/go"/>'
        '    </intent-filter>'
        '  </activity>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".View")
    assert len(ep["intent_filters"]) == 1
    f = ep["intent_filters"][0]
    assert "android.intent.action.VIEW" in f["actions"]
    assert "android.intent.category.BROWSABLE" in f["categories"]
    assert f["data"][0]["scheme"] == "https"
    assert f["data"][0]["host"] == "app.example.com"
    assert f["data"][0]["pathPrefix"] == "/go"


def test_browsable_https_link_marks_component_browser_reachable():
    root = _manifest(
        '<application>'
        '  <activity android:name=".Link" android:exported="true">'
        '    <intent-filter>'
        '      <action android:name="android.intent.action.VIEW"/>'
        '      <category android:name="android.intent.category.BROWSABLE"/>'
        '      <data android:scheme="https" android:host="pay.example.com"/>'
        '    </intent-filter>'
        '  </activity>'
        '</application>'
    )
    model = attack_surface.analyze(root, "com.example.app")
    ep = _by_name(model, ".Link")
    assert ep["browser_reachable"] is True
    assert ep["reachability"] == "browser"
    dl = ep["deep_link"]
    assert "https" in dl["schemes"]
    assert "pay.example.com" in dl["hosts"]
    assert dl["auto_verify"] is False
    assert model["summary"]["browsable_deeplinks"] == 1


def test_deep_link_scheme_resolved_via_resolver():
    """Schemes/hosts stored as @ref resource ids must be resolved to literals."""
    class FakeResolver:
        def resolve(self, v):
            return {"@0x7f10": "myscheme", "@0x7f11": "deep.example.com"}.get(v, v)

    root = _manifest(
        '<application>'
        '  <activity android:name=".R" android:exported="true">'
        '    <intent-filter>'
        '      <action android:name="android.intent.action.VIEW"/>'
        '      <category android:name="android.intent.category.BROWSABLE"/>'
        '      <data android:scheme="@0x7f10" android:host="@0x7f11"/>'
        '    </intent-filter>'
        '  </activity>'
        '</application>'
    )
    ep = _by_name(
        attack_surface.analyze(root, "com.example.app", resolver=FakeResolver()),
        ".R",
    )
    assert "myscheme" in ep["deep_link"]["schemes"]
    assert "deep.example.com" in ep["deep_link"]["hosts"]


# ---------------------------------------------------------------------------
# Content provider surface
# ---------------------------------------------------------------------------

def test_exported_provider_without_permission_is_critical_surface():
    root = _manifest(
        '<application>'
        '  <provider android:name=".Files" android:exported="true"'
        '            android:authorities="com.example.app.files"/>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".Files")
    assert ep["type"] == "provider"
    assert ep["reachability"] == "any_app"
    assert ep["exposure"] in ("high", "critical")
    assert ep["provider"]["authorities"] == "com.example.app.files"


def test_provider_with_overbroad_grant_uri_is_critical():
    root = _manifest(
        '<application>'
        '  <provider android:name=".Grant" android:exported="true"'
        '            android:authorities="com.example.app.grant"'
        '            android:grantUriPermissions="true">'
        '    <grant-uri-permission android:pathPattern=".*"/>'
        '  </provider>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".Grant")
    assert ep["exposure"] == "critical"
    assert any("grant" in rf.lower() for rf in ep["risk_factors"])
    assert ep["provider"]["grant_uri_permissions"] is True


def test_provider_read_write_permissions_captured():
    root = _manifest(
        '<application>'
        '  <provider android:name=".RW" android:exported="true"'
        '            android:authorities="com.example.app.rw"'
        '            android:readPermission="com.example.app.READ"'
        '            android:writePermission="com.example.app.WRITE"/>'
        '</application>'
    )
    ep = _by_name(attack_surface.analyze(root, "com.example.app"), ".RW")
    assert ep["provider"]["read_permission"] == "com.example.app.READ"
    assert ep["provider"]["write_permission"] == "com.example.app.WRITE"


# ---------------------------------------------------------------------------
# Custom permissions inventory
# ---------------------------------------------------------------------------

def test_weak_custom_permissions_flagged_in_inventory():
    root = _manifest(
        '<permission android:name="com.example.app.A" android:protectionLevel="normal"/>'
        '<permission android:name="com.example.app.B" android:protectionLevel="signature"/>'
        '<application/>'
    )
    model = attack_surface.analyze(root, "com.example.app")
    perms = {p["name"]: p for p in model["custom_permissions"]}
    assert perms["com.example.app.A"]["weak"] is True
    assert perms["com.example.app.B"]["weak"] is False


# ---------------------------------------------------------------------------
# Application-level flags
# ---------------------------------------------------------------------------

def test_app_flags_capture_debuggable_backup_cleartext():
    root = _manifest(
        '<application android:debuggable="true" android:allowBackup="true"'
        '             android:usesCleartextTraffic="true"/>'
    )
    flags = attack_surface.analyze(root, "com.example.app")["app_flags"]
    assert flags["debuggable"] is True
    assert flags["allow_backup"] is True
    assert flags["uses_cleartext_traffic"] is True


# ---------------------------------------------------------------------------
# Summary aggregation
# ---------------------------------------------------------------------------

def test_summary_counts_and_exposure_score_reflect_surface():
    root = _manifest(
        '<application>'
        '  <activity android:name=".Internal" android:exported="false"/>'
        '  <activity android:name=".Open" android:exported="true"/>'
        '  <service android:name=".Svc" android:exported="true"/>'
        '  <provider android:name=".P" android:exported="true"'
        '            android:authorities="com.example.app.p"/>'
        '</application>'
    )
    model = attack_surface.analyze(root, "com.example.app")
    summ = model["summary"]
    assert summ["total_components"] == 4
    assert summ["exported_components"] == 3
    assert summ["unprotected_exported"] == 3
    assert summ["exported_providers"] == 1
    assert summ["by_type"]["activity"] == 1  # only the exported one
    # More exposed surfaces → higher score. Bounded to 100.
    assert 0 < summ["exposure_score"] <= 100
    # exposure_counts sum equals number of exported entry points
    assert sum(summ["exposure_counts"].values()) == 3


def test_entry_points_are_sorted_most_exposed_first():
    root = _manifest(
        '<application>'
        '  <activity android:name=".Act" android:exported="true"/>'   # medium
        '  <provider android:name=".P" android:exported="true"'       # high
        '            android:authorities="com.example.app.p"/>'
        '  <provider android:name=".Grant" android:exported="true"'   # critical
        '            android:authorities="com.example.app.g">'
        '    <grant-uri-permission android:pathPattern=".*"/>'
        '  </provider>'
        '</application>'
    )
    order = [ep["exposure"]
             for ep in attack_surface.analyze(root, "com.example.app")["entry_points"]]
    assert order == ["critical", "high", "medium"]


def test_empty_or_missing_manifest_is_safe():
    assert attack_surface.analyze(None, "com.example.app")["entry_points"] == []
    empty = attack_surface.analyze(_manifest("<application/>"), "com.example.app")
    assert empty["summary"]["exposure_score"] == 0
    assert empty["entry_points"] == []


# ---------------------------------------------------------------------------
# iOS URL-scheme surface
# ---------------------------------------------------------------------------

def test_ios_url_schemes_become_entry_points():
    model = attack_surface.analyze_ios(
        url_schemes=["myapp", "fb123456"],
        bundle_id="com.example.iosapp",
    )
    names = {ep["name"] for ep in model["entry_points"]}
    assert "myapp" in names and "fb123456" in names
    for ep in model["entry_points"]:
        assert ep["type"] == "url_scheme"
        assert ep["reachability"] == "browser"
    assert model["summary"]["exported_components"] == 2
