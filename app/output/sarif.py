"""SARIF v2.1.0 export for CI / GitHub code-scanning integration."""
from __future__ import annotations

from typing import Any

SARIF_VERSION = "2.1.0"
SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

SEV_TO_LEVEL = {
    "critical": "error", "high": "error", "medium": "warning",
    "warning": "warning", "low": "note", "info": "note",
}


def _result(rule_id: str, level: str, message: str,
            location: dict | None = None,
            properties: dict | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
    }
    if location:
        out["locations"] = [{"physicalLocation": location}]
    if properties:
        out["properties"] = properties
    return out


def _phys_location(path: str, line: int = 0) -> dict:
    loc: dict[str, Any] = {"artifactLocation": {"uri": path}}
    if line:
        loc["region"] = {"startLine": line}
    return loc


def render(scan: Any) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    rules: dict[str, dict[str, Any]] = {}

    def _rule(rid: str, short: str, full: str = "", cwe: str = "") -> None:
        if rid in rules:
            return
        entry: dict[str, Any] = {
            "id": rid,
            "shortDescription": {"text": short[:200]},
            "fullDescription": {"text": full or short},
        }
        if cwe:
            entry["properties"] = {"tags": [cwe]}
        rules[rid] = entry

    # Manifest security
    for f in scan.manifest_security or []:
        rid = f.get("rule", "manifest_finding")
        _rule(rid, f.get("title", ""), f.get("description", ""), f.get("cwe", ""))
        results.append(_result(
            rid,
            SEV_TO_LEVEL.get((f.get("severity") or "info").lower(), "note"),
            f.get("title", ""),
            _phys_location("AndroidManifest.xml"),
            {"cwe": f.get("cwe", "")},
        ))

    # Code SAST
    for f in (scan.code_sast or {}).get("findings", []) or []:
        rid = f.get("id", "sast_finding")
        _rule(rid, f.get("message", ""), "", f.get("cwe", ""))
        for path, lines in (f.get("files") or {}).items():
            for raw_line in str(lines).split(","):
                try:
                    ln = int(raw_line.strip())
                except ValueError:
                    ln = 0
                results.append(_result(
                    rid,
                    SEV_TO_LEVEL.get((f.get("severity") or "info").lower(), "note"),
                    f.get("message", ""),
                    _phys_location(path, ln),
                    {"cwe": f.get("cwe", ""), "owasp": f.get("owasp_mobile", ""),
                     "masvs": f.get("masvs", "")},
                ))

    # Sensitive APIs
    for f in scan.sensitive_apis or []:
        rid = f.get("rule", "sensitive_api")
        _rule(rid, f.get("title", ""), "", f.get("cwe", ""))
        results.append(_result(
            rid,
            SEV_TO_LEVEL.get((f.get("severity") or "info").lower(), "note"),
            f.get("title", ""),
            _phys_location("dex://strings"),
            {"needle": f.get("needle", "")},
        ))

    # iOS binary security
    for f in (scan.binary_security or {}).get("findings", []) or []:
        rid = f.get("rule", "ios_binary")
        _rule(rid, f.get("title", ""), f.get("description", ""), f.get("cwe", ""))
        results.append(_result(
            rid,
            SEV_TO_LEVEL.get((f.get("severity") or "info").lower(), "note"),
            f.get("title", ""),
            _phys_location("(main binary)"),
            {"cwe": f.get("cwe", "")},
        ))

    # ATS
    for f in (scan.ats_analysis or {}).get("findings", []) or []:
        rid = f.get("rule", "ios_ats")
        _rule(rid, f.get("title", ""), f.get("description", ""), f.get("cwe", ""))
        results.append(_result(
            rid,
            SEV_TO_LEVEL.get((f.get("severity") or "info").lower(), "note"),
            f.get("title", ""),
            _phys_location("Info.plist"),
        ))

    # NSC
    for f in (scan.network_security_config or {}).get("findings", []) or []:
        rid = f.get("rule", "nsc")
        _rule(rid, f.get("title", ""), f.get("description", ""), f.get("cwe", ""))
        results.append(_result(
            rid,
            SEV_TO_LEVEL.get((f.get("severity") or "info").lower(), "note"),
            f.get("title", ""),
            _phys_location("res/xml/network_security_config.xml"),
        ))

    # LLM structural findings
    for f in scan.structural_findings or []:
        rid = "llm_structural_" + (f.get("category") or "general")
        _rule(rid, f.get("title", ""), f.get("description", ""), f.get("cwe", ""))
        results.append(_result(
            rid,
            SEV_TO_LEVEL.get((f.get("severity") or "info").lower(), "note"),
            f.get("title", ""),
            _phys_location(", ".join(f.get("evidence", []) or []) or "(structural)"),
            {"cwe": f.get("cwe", ""), "remediation": f.get("remediation", "")},
        ))

    # Confirmed secrets — single rule per category
    for s in scan.confirmed_secrets or []:
        rid = "secret_" + (s.get("llm_category") or s.get("category") or "unknown")
        _rule(rid, "Confirmed secret / PII", "", "")
        results.append(_result(
            rid,
            SEV_TO_LEVEL.get((s.get("severity") or "warning").lower(), "warning"),
            (s.get("key", "") + "=" if s.get("key") else "")
                + (s.get("masked_value") or ""),
            _phys_location(s.get("file_path", ""), int(s.get("line_number") or 0)),
            {"confidence": s.get("llm_confidence")},
        ))

    return {
        "$schema": SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "apka",
                        "informationUri": "https://github.com/local/apk-analyzer",
                        "rules": list(rules.values()),
                        "version": "0.1.0",
                    }
                },
                "results": results,
                "properties": {
                    "scan_id": scan.id,
                    "sha256": scan.sha256,
                    "package": scan.package_name,
                    "platform": (scan.platform.value
                                 if hasattr(scan.platform, "value") else scan.platform),
                },
            }
        ],
    }
