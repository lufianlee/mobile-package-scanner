"""Android Network Security Config (network_security_config.xml) analysis."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

log = logging.getLogger(__name__)


def _new(severity: str, rule: str, title: str, description: str,
         cwe: str = "CWE-319", remediation: str = "") -> dict[str, Any]:
    return {
        "rule": rule, "severity": severity, "title": title,
        "description": description, "cwe": cwe, "remediation": remediation,
    }


def find_nsc_files(extract_root: Path) -> list[Path]:
    """Locate network_security_config.xml or any *_security_config.xml under res/xml."""
    out: list[Path] = []
    if not extract_root.is_dir():
        return out
    candidates = list(extract_root.rglob("res/xml/*.xml"))
    for p in candidates:
        try:
            if not p.is_file():
                continue
            head = p.read_text(encoding="utf-8", errors="replace")[:512]
            if "<network-security-config" in head:
                out.append(p)
        except OSError as e:
            log.debug("skip %s: %s", p, e)
    return out


def analyze(nsc_path: Path) -> dict[str, Any]:
    """Parse one network_security_config.xml and emit findings + structured info."""
    info: dict[str, Any] = {
        "file": str(nsc_path),
        "base_config": {},
        "domain_configs": [],
        "findings": [],
        "errors": [],
    }
    try:
        tree = ET.parse(nsc_path)
        root = tree.getroot()
    except (ET.ParseError, OSError) as e:
        info["errors"].append(f"parse failed: {e}")
        return info

    # base-config
    base = root.find("base-config")
    if base is not None:
        cleartext = base.get("cleartextTrafficPermitted", "false").lower() == "true"
        info["base_config"]["cleartextTrafficPermitted"] = cleartext
        ta = base.find("trust-anchors")
        if ta is not None:
            info["base_config"]["custom_trust_anchors"] = [
                c.get("src", "") for c in ta.findall("certificates")
            ]
        if cleartext:
            info["findings"].append(_new(
                "high", "nsc_base_cleartext_allowed",
                "base-config가 cleartextTrafficPermitted=true",
                "전체 도메인에 대해 평문 HTTP가 허용됩니다.",
                remediation="cleartextTrafficPermitted=false로 변경하고 필요한 도메인만 예외 처리.",
            ))
        for src in info["base_config"].get("custom_trust_anchors", []):
            if src.startswith("@raw") or src.startswith("user"):
                info["findings"].append(_new(
                    "medium", "nsc_custom_trust_anchor",
                    f"base-config가 사용자 정의 trust-anchor 사용: {src}",
                    "시스템 CA가 아닌 번들된 CA / 사용자 CA를 신뢰하도록 설정되어 있습니다.",
                    remediation="필요성을 검토하고, 가능하면 시스템 CA만 사용.",
                ))

    # domain-config (potentially nested)
    for dc in root.iter("domain-config"):
        d_info: dict[str, Any] = {
            "domains": [d.text or "" for d in dc.findall("domain")],
            "cleartextTrafficPermitted": dc.get("cleartextTrafficPermitted") == "true",
            "trust_anchors": [],
            "pin_set": [],
        }
        ta = dc.find("trust-anchors")
        if ta is not None:
            d_info["trust_anchors"] = [
                c.get("src", "") for c in ta.findall("certificates")
            ]
        ps = dc.find("pin-set")
        if ps is not None:
            d_info["pin_set"] = [p.text or "" for p in ps.findall("pin")]
        info["domain_configs"].append(d_info)

        if d_info["cleartextTrafficPermitted"]:
            info["findings"].append(_new(
                "high", "nsc_domain_cleartext_allowed",
                f"도메인 평문 허용: {', '.join(d_info['domains'])}",
                "특정 도메인에 대해 평문 통신을 허용 — MITM 위험.",
                remediation="HTTPS 전환 후 cleartext 예외 제거.",
            ))
        if d_info["pin_set"]:
            info["findings"].append({
                "rule": "nsc_pin_set_present",
                "severity": "info",
                "title": f"공개키 핀셋 적용: {', '.join(d_info['domains'])}",
                "description": f"{len(d_info['pin_set'])}개 핀 등록됨.",
                "cwe": "",
                "remediation": "핀 만료일(expiration)·백업 핀 존재 확인.",
            })

    return info


def analyze_all(extract_root: Path) -> dict[str, Any]:
    files = find_nsc_files(extract_root)
    if not files:
        return {"present": False, "findings": [], "configs": []}
    configs = [analyze(f) for f in files]
    findings: list[dict] = []
    for c in configs:
        findings.extend(c.get("findings", []))
    return {"present": True, "findings": findings, "configs": configs}
