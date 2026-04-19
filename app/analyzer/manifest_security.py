"""Android manifest security checks (Phase 4 — resolver-aware).

Rules now receive an optional ArscResolver so they can surface real values
for resource-referenced attributes (Kakao app key, deep-link schemes, backup-
rule XML paths, etc.) instead of opaque `@7F120110` refs.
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


def _resolve(resolver, value):
    """Resolve an @ref via resolver when available; return value unchanged otherwise."""
    if resolver is None or value is None:
        return value
    try:
        return resolver.resolve(value)
    except Exception:
        return value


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


def analyze_manifest(xml_root, package: str = "", resolver=None) -> list[dict[str, Any]]:
    """Run all manifest security rules. Returns a flat list of finding dicts."""
    if xml_root is None:
        return []

    findings: list[dict[str, Any]] = []

    # ----- <application> level checks -----
    app_elem = xml_root.find(".//application")
    if app_elem is not None:
        debuggable = _attr(app_elem, "debuggable")
        allow_backup = _attr(app_elem, "allowBackup")
        cleartext = _attr(app_elem, "usesCleartextTraffic")
        nsc = _attr(app_elem, "networkSecurityConfig")
        test_only = _attr(app_elem, "testOnly")
        legacy_ext = _attr(app_elem, "requestLegacyExternalStorage")
        extract_native = _attr(app_elem, "extractNativeLibs")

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

        # --- H2: cleartext × NSC 조합 critical rule ---
        if cleartext == "true" and not nsc:
            findings.append(_new(
                "critical", "manifest_cleartext_and_no_nsc",
                "전체 평문 트래픽 허용 + NSC 미선언 (조합 위험)",
                "usesCleartextTraffic=true가 선언돼 있고 networkSecurityConfig도 "
                "없어 모든 도메인에 대해 평문 HTTP가 허용됩니다. 결제/인증 등 "
                "민감 경로가 MITM에 완전히 노출됩니다.",
                cwe="CWE-319",
                remediation="networkSecurityConfig를 추가해 기본 cleartext=false로 "
                            "두고, 필요한 도메인만 예외 처리하세요. 전역 평문 허용 금지.",
            ))
        elif cleartext == "true":
            findings.append(_new(
                "high", "manifest_cleartext_traffic",
                "android:usesCleartextTraffic=true",
                "Cleartext (HTTP) network traffic is permitted. Susceptible to "
                "eavesdropping and MITM.",
                cwe="CWE-319",
                remediation="Remove the attribute or set it to false; use HTTPS "
                            "with proper certificate validation.",
            ))
        elif not nsc:
            findings.append(_new(
                "low", "manifest_no_network_security_config",
                "No networkSecurityConfig declared",
                "App relies on platform defaults for trust anchors and cleartext "
                "policy.",
                cwe="CWE-295",
                remediation="Add android:networkSecurityConfig=\"@xml/...\" and "
                            "pin/disable cleartext per host as needed.",
            ))

        if test_only == "true":
            findings.append(_new(
                "medium", "manifest_test_only",
                "android:testOnly=true",
                "App is marked test-only and bypasses some Play Store / device "
                "protections; should never ship to production.",
                cwe="CWE-489",
                remediation="Remove android:testOnly for release builds.",
            ))

        # --- H3: requestLegacyExternalStorage ---
        if legacy_ext == "true":
            findings.append(_new(
                "medium", "manifest_legacy_external_storage",
                "android:requestLegacyExternalStorage=true",
                "Android 10+ scoped storage를 우회해 기존 전체 외부 저장소 API로 "
                "접근합니다. 다른 앱의 파일 열람 가능성 + 프라이버시 역행 신호.",
                cwe="CWE-276",
                remediation="targetSdk 29+에선 Scoped Storage / MediaStore / SAF 사용 "
                            "전환이 원칙입니다.",
            ))

        if extract_native == "true":
            findings.append(_new(
                "info", "manifest_extract_native_libs",
                "android:extractNativeLibs=true (레거시)",
                "APK 설치 시 네이티브 라이브러리가 분리 추출돼 device 디스크 점유가 "
                "커집니다. Android 6+ 기본값은 false (in-APK 로드).",
                remediation="extractNativeLibs=\"false\" 권장.",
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

    # ----- exported components (activity, activity-alias, service, receiver, provider) -----
    for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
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

            if kind == "provider":
                # H5: deep check on exported providers
                path_perms = elem.findall("path-permission")
                grant_uri = elem.find("grant-uri-permission")
                authorities = _attr(elem, "authorities") or ""
                if not permission and not path_perms:
                    findings.append(_new(
                        "high", "exported_provider_no_permission",
                        f"Exported provider without permission: {name}",
                        f"authorities={authorities}. android:permission과 "
                        "path-permission이 모두 없어 외부 호출을 제한할 수단이 "
                        "없습니다. content:// URI가 그대로 노출됩니다.",
                        cwe="CWE-926",
                        evidence=ev + [f"authorities={authorities}"],
                        remediation="android:exported=\"false\"로 변경하거나, "
                                    "signature 수준의 android:permission, 또는 "
                                    "path-permission으로 URI 범위를 좁히세요.",
                    ))
                elif not permission and path_perms:
                    findings.append(_new(
                        "medium", "exported_provider_only_path_permission",
                        f"Exported provider protected only by path-permission: {name}",
                        "전체 provider 권한은 없고 path-permission만 존재합니다. "
                        "모든 경로가 제대로 커버되는지 확인 필요.",
                        cwe="CWE-926",
                        evidence=ev + [f"authorities={authorities}",
                                       f"path-permissions={len(path_perms)}"],
                    ))
                if grant_uri is not None:
                    path_pattern = _attr(grant_uri, "pathPattern")
                    path_val = _attr(grant_uri, "path")
                    if path_pattern == "*" or path_val == "/" or \
                            (path_pattern and path_pattern.startswith(".*")):
                        findings.append(_new(
                            "high", "provider_overbroad_grant_uri",
                            f"Provider grants overly broad URIs: {name}",
                            "grant-uri-permission이 모든 URI 또는 루트 경로를 "
                            "grantable로 노출합니다. 호출자 신분과 무관하게 임시 "
                            "R/W 권한이 주어집니다.",
                            cwe="CWE-926",
                            evidence=ev,
                            remediation="grant-uri-permission을 특정 경로로 제한.",
                        ))
            else:
                sev = "medium" if kind in ("activity", "activity-alias", "receiver") else "high"
                if not permission:
                    findings.append(_new(
                        sev, f"exported_{kind.replace('-', '_')}_no_permission",
                        f"Exported {kind} without permission: {name}",
                        f"{kind.capitalize()}가 외부 노출(exported=true 또는 "
                        "intent-filter)되어 있고 custom signature-level 권한으로 "
                        "보호되지 않습니다.",
                        cwe="CWE-926",
                        evidence=ev,
                        remediation=f"android:exported=\"false\"로 변경하거나 "
                                    f"android:permission=\"<signature-level>\"를 "
                                    f"적용하세요.",
                    ))

    # ----- task affinity / intent filter priority / custom perm strength -----
    for activity in xml_root.iter("activity"):
        affinity = _attr(activity, "taskAffinity")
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

    # ----- H6: HTTPS deep-link without autoVerify -----
    for activity in xml_root.iter("activity"):
        a_name = _attr(activity, "name") or "<unnamed>"
        for filt in activity.findall("intent-filter"):
            actions = [a.get(f"{ANDROID_NS}name", "")
                       for a in filt.findall("action")]
            cats = [c.get(f"{ANDROID_NS}name", "")
                    for c in filt.findall("category")]
            if "android.intent.action.VIEW" not in actions:
                continue
            if "android.intent.category.BROWSABLE" not in cats:
                continue
            schemes = []
            hosts = []
            for d in filt.findall("data"):
                s = _resolve(resolver, d.get(f"{ANDROID_NS}scheme"))
                h = _resolve(resolver, d.get(f"{ANDROID_NS}host"))
                if s:
                    schemes.append(s)
                if h:
                    hosts.append(h)
            is_https = any(s == "https" for s in schemes)
            auto = filt.get(f"{ANDROID_NS}autoVerify") == "true"
            if is_https and not auto and hosts:
                findings.append(_new(
                    "medium", "deeplink_https_no_autoverify",
                    f"HTTPS 딥링크에 autoVerify 미설정: {a_name}",
                    f"hosts={hosts} — 악성 앱이 같은 URL 패턴을 선점해 링크를 "
                    "가로챌 수 있습니다 (App-link 검증 미작동).",
                    cwe="CWE-289",
                    evidence=[f"activity={a_name}", f"hosts={hosts}"],
                    remediation="android:autoVerify=\"true\" 적용 + 각 호스트 루트에 "
                                "/.well-known/assetlinks.json 게시.",
                ))

    # ----- M3: <queries> element (Android 11+ package visibility) -----
    q = xml_root.find("queries")
    if q is not None:
        intents = q.findall("intent")
        packages = q.findall("package")
        providers = q.findall("provider")
        # Overly broad: many generic action intents OR ACTION_MAIN with no category
        for i in intents:
            action = i.find("action")
            if action is not None and action.get(f"{ANDROID_NS}name") == \
                    "android.intent.action.MAIN":
                findings.append(_new(
                    "low", "queries_action_main",
                    "<queries>에 ACTION_MAIN 선언",
                    "MAIN action으로 쿼리하면 거의 모든 설치 앱이 보입니다. "
                    "QUERY_ALL_PACKAGES에 준하는 가시성.",
                    cwe="CWE-359",
                ))
                break
        if len(packages) > 30:
            findings.append(_new(
                "low", "queries_many_packages",
                f"<queries>에 직접 선언된 패키지 {len(packages)}개",
                "가시성 대상 패키지가 많습니다. 실제로 필요한지 검토 필요.",
            ))

    # ----- M4: uses-native-library + extractNativeLibs context -----
    native_libs = [e.get(f"{ANDROID_NS}name")
                   for e in xml_root.iter("uses-native-library")]
    # (report-only — collected for metadata; no findings unless required library missing)

    return findings


def collect_metadata(xml_root, resolver=None) -> dict[str, Any]:
    """Report-only metadata (report template uses this for context tables).

    Includes:
      - meta-data entries with resolved values (so Kakao keys etc. appear literal)
      - uses-feature summary
      - <queries> raw contents
      - multi-process components
      - stamp.source / Play provenance
      - uses-native-library list
    """
    if xml_root is None:
        return {}

    out: dict[str, Any] = {
        "meta_data": [],
        "uses_features": [],
        "queries": {"intents": 0, "packages": 0, "providers": 0},
        "multi_process_components": [],
        "stamp_source": None,
        "uses_native_libraries": [],
    }

    app_elem = xml_root.find(".//application")
    if app_elem is not None:
        for md in xml_root.iter("meta-data"):
            name = _attr(md, "name")
            raw = _attr(md, "value") or _attr(md, "resource")
            resolved = _resolve(resolver, raw)
            out["meta_data"].append({
                "name": name,
                "raw": raw,
                "resolved": resolved if resolved != raw else None,
            })
            if name == "com.android.stamp.source":
                out["stamp_source"] = resolved or raw

    for uf in xml_root.iter("uses-feature"):
        nm = _attr(uf, "name")
        required = _attr(uf, "required")
        if nm:
            out["uses_features"].append({
                "name": nm,
                "required": required != "false",
            })

    q = xml_root.find("queries")
    if q is not None:
        out["queries"] = {
            "intents": len(q.findall("intent")),
            "packages": len(q.findall("package")),
            "providers": len(q.findall("provider")),
        }

    for unl in xml_root.iter("uses-native-library"):
        nm = _attr(unl, "name")
        required = _attr(unl, "required") != "false"
        if nm:
            out["uses_native_libraries"].append({"name": nm, "required": required})

    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for e in xml_root.iter(tag):
            proc = _attr(e, "process")
            if proc:
                out["multi_process_components"].append({
                    "type": tag,
                    "name": _attr(e, "name"),
                    "process": proc,
                })

    return out
