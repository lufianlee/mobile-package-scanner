"""Android manifest security checks.

Each rule inspects the parsed AndroidManifest.xml (lxml Element from
androguard) and emits zero-or-more findings. Findings are dicts with a stable
schema so they can be serialized to JSON and rendered in templates.
"""
from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _attr(elem, name: str) -> str | None:
    if elem is None:
        return None
    v = elem.get(f"{ANDROID_NS}{name}")
    return v if v is not None else None


def _new(severity: str, rule: str, title: str, description: str,
         cwe: str = "", evidence: list[str] | None = None,
         remediation: str = "") -> dict[str, Any]:
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "description": description,
        "cwe": cwe,
        "evidence": evidence or [],
        "remediation": remediation,
    }


def analyze_manifest(xml_root, package: str = "") -> list[dict[str, Any]]:
    """Run all manifest security rules. Returns a flat list of finding dicts."""
    if xml_root is None:
        return []

    findings: list[dict[str, Any]] = []

    # ----- <application> level checks -----
    app_elem = xml_root.find(".//application")
    if app_elem is not None:
        debuggable = _attr(app_elem, "debuggable")
        if debuggable == "true":
            findings.append(_new(
                "high", "manifest_debuggable",
                "android:debuggable=true",
                "Application is debuggable in production. Attackers can attach "
                "a debugger and inspect / manipulate process memory.",
                cwe="CWE-489",
                remediation="Set android:debuggable=\"false\" or omit the attribute "
                            "for release builds.",
            ))

        allow_backup = _attr(app_elem, "allowBackup")
        if allow_backup is None or allow_backup.lower() == "true":
            findings.append(_new(
                "medium", "manifest_allow_backup",
                "android:allowBackup is true (default)",
                "Application data can be extracted via `adb backup` on devices "
                "with USB debugging — including credentials and PII stored in "
                "internal storage.",
                cwe="CWE-200",
                remediation="Set android:allowBackup=\"false\" unless backup is "
                            "an explicit product requirement.",
            ))

        cleartext = _attr(app_elem, "usesCleartextTraffic")
        if cleartext == "true":
            findings.append(_new(
                "high", "manifest_cleartext_traffic",
                "android:usesCleartextTraffic=true",
                "Cleartext (HTTP) network traffic is permitted. Susceptible to "
                "eavesdropping and MITM.",
                cwe="CWE-319",
                remediation="Remove the attribute or set it to false; use HTTPS "
                            "with proper certificate validation.",
            ))

        nsc = _attr(app_elem, "networkSecurityConfig")
        if not nsc:
            findings.append(_new(
                "low", "manifest_no_network_security_config",
                "No networkSecurityConfig declared",
                "App relies on platform defaults for trust anchors and cleartext "
                "policy. A custom network_security_config.xml gives explicit "
                "control over pinning, trust anchors, and cleartext exemptions.",
                cwe="CWE-295",
                remediation="Add android:networkSecurityConfig=\"@xml/network_security_config\" "
                            "and pin/disable cleartext per host as needed.",
            ))

        test_only = _attr(app_elem, "testOnly")
        if test_only == "true":
            findings.append(_new(
                "medium", "manifest_test_only",
                "android:testOnly=true",
                "App is marked test-only and bypasses some Play Store / device "
                "protections; should never ship to production.",
                cwe="CWE-489",
                remediation="Remove android:testOnly for release builds.",
            ))

    # ----- <uses-sdk> -----
    min_sdk_elem = xml_root.find(".//uses-sdk")
    min_sdk = _attr(min_sdk_elem, "minSdkVersion") if min_sdk_elem is not None else None
    target_sdk = _attr(min_sdk_elem, "targetSdkVersion") if min_sdk_elem is not None else None

    try:
        if min_sdk and int(min_sdk) < 23:
            findings.append(_new(
                "medium", "manifest_low_min_sdk",
                f"minSdkVersion={min_sdk} (<23)",
                "Supports devices below Android 6.0 which lack runtime "
                "permissions and have known platform CVEs that won't be patched.",
                cwe="CWE-1104",
                remediation="Raise minSdkVersion to ≥23 if business allows.",
            ))
    except (TypeError, ValueError):
        pass

    try:
        if target_sdk and int(target_sdk) < 30:
            findings.append(_new(
                "low", "manifest_low_target_sdk",
                f"targetSdkVersion={target_sdk} (<30)",
                "Target SDK is below modern security/privacy hardening "
                "(scoped storage, package visibility, etc.).",
                cwe="CWE-1104",
                remediation="Raise targetSdkVersion; required by Play Store.",
            ))
    except (TypeError, ValueError):
        pass

    # ----- exported components -----
    for kind in ("activity", "service", "receiver", "provider"):
        for elem in xml_root.iter(kind):
            name = _attr(elem, "name") or "<unnamed>"
            exported_attr = _attr(elem, "exported")
            has_filter = elem.find("intent-filter") is not None
            permission = _attr(elem, "permission")
            is_exported = (
                exported_attr == "true" if exported_attr is not None else has_filter
            )
            if not is_exported:
                continue

            ev = [f"<{kind} android:name=\"{name}\">"]
            if not permission:
                # Provider exports without grantUriPermissions need special caution
                if kind == "provider":
                    findings.append(_new(
                        "high", f"exported_provider_no_permission",
                        f"Exported provider without permission: {name}",
                        "Content provider is exported and has no android:permission. "
                        "Other apps can read/write its URIs unless the provider "
                        "imposes its own checks in code.",
                        cwe="CWE-926",
                        evidence=ev,
                        remediation="Set android:exported=\"false\", or guard with "
                                    "android:permission and proper grantUriPermissions.",
                    ))
                else:
                    sev = "medium" if kind in ("activity", "receiver") else "high"
                    findings.append(_new(
                        sev, f"exported_{kind}_no_permission",
                        f"Exported {kind} without permission: {name}",
                        f"{kind.capitalize()} is exported (intent-filter or "
                        "explicit exported=true) and is not protected by a "
                        "custom signature-level permission.",
                        cwe="CWE-926",
                        evidence=ev,
                        remediation=f"Set android:exported=\"false\" if not "
                                    f"externally consumed, or add a custom "
                                    f"signature-level android:permission.",
                    ))

            # Provider URI grant patterns
            if kind == "provider":
                grant_uri = elem.find("grant-uri-permission")
                if grant_uri is not None:
                    path_pattern = _attr(grant_uri, "pathPattern")
                    if path_pattern == "*" or _attr(grant_uri, "path") == "/":
                        findings.append(_new(
                            "high", "provider_overbroad_grant_uri",
                            f"Provider grants all URIs: {name}",
                            "grant-uri-permission with pathPattern=\"*\" or path=\"/\" "
                            "lets ANY caller obtain temporary read/write to any URI.",
                            cwe="CWE-926",
                            evidence=ev,
                            remediation="Restrict grant-uri-permission to specific paths.",
                        ))

    # ----- task affinity / launchMode hijack risk -----
    for activity in xml_root.iter("activity"):
        affinity = _attr(activity, "taskAffinity")
        launch_mode = _attr(activity, "launchMode")
        name = _attr(activity, "name") or "<unnamed>"
        if affinity == "" or (
            affinity and package and not affinity.startswith(package)
        ):
            findings.append(_new(
                "medium", "task_affinity_hijack",
                f"Suspicious taskAffinity on {name}",
                f"taskAffinity=\"{affinity}\" can be used by malicious apps to "
                "hijack the task and stage UI overlay attacks.",
                cwe="CWE-925",
                remediation="Remove taskAffinity or set it to the package name.",
            ))
        if launch_mode in ("singleTask", "singleInstance"):
            # informational — many legit uses
            pass

    # ----- intent filters with priority -----
    for filt in xml_root.iter("intent-filter"):
        try:
            prio = int(_attr(filt, "priority") or "0")
        except (TypeError, ValueError):
            prio = 0
        if prio >= 1000:
            owner = filt.getparent() if hasattr(filt, "getparent") else None
            owner_name = _attr(owner, "name") if owner is not None else "?"
            findings.append(_new(
                "low", "high_priority_intent_filter",
                f"intent-filter priority={prio} on {owner_name}",
                "High-priority intent filter can intercept system or other-app "
                "broadcasts ahead of legitimate handlers.",
                cwe="CWE-927",
                remediation="Use the lowest practical priority; document why if elevated.",
            ))

    # ----- custom permissions with weak protection level -----
    for perm in xml_root.iter("permission"):
        name = _attr(perm, "name") or "<unnamed>"
        proto = (_attr(perm, "protectionLevel") or "normal").lower()
        if "signature" not in proto and "system" not in proto:
            findings.append(_new(
                "medium", "weak_custom_permission",
                f"Custom permission with weak protectionLevel: {name}",
                f"Custom permission \"{name}\" uses protectionLevel=\"{proto}\" "
                "(normal/dangerous). Any app can request it.",
                cwe="CWE-275",
                remediation="Use protectionLevel=\"signature\" so only apps "
                            "signed with the same key can hold the permission.",
            ))

    return findings
