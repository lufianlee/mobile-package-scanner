"""Android backup policy analysis.

Resolves the `android:dataExtractionRules` (Android 12+) and
`android:fullBackupContent` (legacy) resource references, reads the referenced
XML via the ARSC resolver, and flags findings based on what's backed up.

Attacker model: `adb backup` / device transfer / cloud backup all export the
data. Including sensitive paths (sharedpref, database, shell-homed secrets)
without an explicit exclude is a storage-leak finding.
"""
from __future__ import annotations

import logging
from typing import Any
from xml.etree import ElementTree as ET

log = logging.getLogger(__name__)

NS = "{http://schemas.android.com/apk/res/android}"

SENSITIVE_DOMAINS = ("database", "sharedpref", "file", "root")


def _new(severity: str, rule: str, title: str, description: str,
         cwe: str = "CWE-200", remediation: str = "",
         evidence: list[str] | None = None) -> dict[str, Any]:
    return {
        "rule": rule, "severity": severity, "title": title,
        "description": description, "cwe": cwe,
        "remediation": remediation, "evidence": evidence or [],
    }


def analyze(xml_root, resolver) -> dict[str, Any]:
    """Return {"findings": [...], "data_extraction_rules": str | None,
    "full_backup_content": str | None, "policy": {...}}."""
    out: dict[str, Any] = {
        "findings": [],
        "data_extraction_rules": None,
        "full_backup_content": None,
        "policy": {},
    }
    if xml_root is None:
        return out

    app = xml_root.find(".//application")
    if app is None:
        return out

    der_ref = app.get(f"{NS}dataExtractionRules")
    fbc_ref = app.get(f"{NS}fullBackupContent")
    fbc_flag_false = app.get(f"{NS}fullBackupContent") == "false"
    allow_backup = app.get(f"{NS}allowBackup")

    # If allowBackup=false and no custom rules, backup is disabled — positive.
    if allow_backup == "false" and not der_ref and not fbc_ref:
        out["findings"].append(_new(
            "info", "backup_disabled",
            "allowBackup=false — adb/device-transfer 백업 비활성",
            "백업 경로가 존재하지 않아 민감 데이터 유출 벡터 하나가 차단됩니다.",
            cwe="",
        ))
        return out

    # Resolve data-extraction-rules (Android 12+)
    if resolver and der_ref:
        path = resolver.resolve_xml_path(der_ref)
        out["data_extraction_rules"] = path
        xml_text = resolver.read_axml_text(path) if path else None
        if xml_text:
            _analyze_data_extraction_rules(xml_text, out)

    # Resolve full-backup-content (legacy, still honored)
    if resolver and fbc_ref and not fbc_flag_false:
        path = resolver.resolve_xml_path(fbc_ref)
        out["full_backup_content"] = path
        xml_text = resolver.read_axml_text(path) if path else None
        if xml_text:
            _analyze_full_backup_content(xml_text, out)

    return out


def _analyze_data_extraction_rules(xml_text: str, out: dict[str, Any]) -> None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        out["findings"].append(_new(
            "info", "backup_rules_parse_failed",
            "dataExtractionRules XML 파싱 실패",
            f"{e}", cwe="",
        ))
        return

    policy: dict[str, Any] = {"cloud-backup": {"includes": [], "excludes": []},
                              "device-transfer": {"includes": [], "excludes": []}}

    for kind in ("cloud-backup", "device-transfer"):
        section = root.find(kind)
        if section is None:
            continue
        for child in section:
            tag = (child.tag or "").rsplit("}", 1)[-1]
            domain = child.get("domain", "")
            path = child.get("path", "")
            entry = {"domain": domain, "path": path}
            if tag == "include":
                policy[kind]["includes"].append(entry)
            elif tag == "exclude":
                policy[kind]["excludes"].append(entry)
    out["policy"].update(policy)

    for kind, pol in policy.items():
        # Findings:
        # - Any <include> of a sensitive domain with no exclude list narrowing it
        # - "disableIfNoEncryptionCapabilities" missing for cloud-backup
        for inc in pol["includes"]:
            if inc["domain"] in SENSITIVE_DOMAINS:
                out["findings"].append(_new(
                    "high", f"backup_includes_sensitive_{kind}",
                    f"{kind}: 민감 domain '{inc['domain']}' include",
                    f"{kind}에 sensitive domain='{inc['domain']}' "
                    f"path='{inc['path']}'가 include로 지정됨. 해당 경로의 "
                    "데이터베이스/SharedPref/파일이 백업에 포함됩니다.",
                    remediation="토큰·세션·결제 관련 경로는 exclude로 제외하세요.",
                    evidence=[f"domain={inc['domain']} path={inc['path']}"],
                ))
        # No includes AND no excludes → platform default policy (everything incl.)
        if not pol["includes"] and not pol["excludes"]:
            out["findings"].append(_new(
                "medium", f"backup_default_policy_{kind}",
                f"{kind}: 명시적 include/exclude 규칙 없음",
                "규칙이 비어 있으면 플랫폼 기본값에 따라 전체 데이터가 백업될 수 "
                "있습니다.",
                remediation="최소한 database/sharedpref의 민감 파일을 exclude로 명시.",
            ))

    # Also check disableIfNoEncryptionCapabilities flag for cloud-backup
    cb = root.find("cloud-backup")
    if cb is not None:
        disable_attr = cb.get("disableIfNoEncryptionCapabilities")
        if disable_attr is None or disable_attr == "false":
            out["findings"].append(_new(
                "low", "backup_no_e2e_requirement",
                "cloud-backup disableIfNoEncryptionCapabilities 미설정",
                "디바이스에 E2E 암호화 능력이 없어도 백업이 진행됩니다.",
                remediation="disableIfNoEncryptionCapabilities=\"true\" 권장.",
            ))


def _analyze_full_backup_content(xml_text: str, out: dict[str, Any]) -> None:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return
    includes: list[dict] = []
    excludes: list[dict] = []
    for child in root:
        tag = (child.tag or "").rsplit("}", 1)[-1]
        domain = child.get("domain", "")
        path = child.get("path", "")
        entry = {"domain": domain, "path": path}
        if tag == "include":
            includes.append(entry)
        elif tag == "exclude":
            excludes.append(entry)
    out["policy"]["full_backup_content"] = {"includes": includes, "excludes": excludes}

    for inc in includes:
        if inc["domain"] in SENSITIVE_DOMAINS:
            out["findings"].append(_new(
                "high", "legacy_backup_includes_sensitive",
                f"fullBackupContent: 민감 domain '{inc['domain']}' include",
                f"domain='{inc['domain']}' path='{inc['path']}' — adb backup으로 "
                "추출 가능한 경로에 민감 데이터가 포함됨.",
                remediation="해당 경로를 exclude하거나, 최신 Android에선 "
                            "dataExtractionRules 기반 정책으로 마이그레이션.",
                evidence=[f"domain={inc['domain']} path={inc['path']}"],
            ))
