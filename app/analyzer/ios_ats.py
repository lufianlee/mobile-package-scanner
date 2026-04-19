"""iOS App Transport Security (ATS) detailed breakdown + frameworks listing."""
from __future__ import annotations

from pathlib import Path
from typing import Any


def analyze_ats(ats: dict[str, Any] | None) -> dict[str, Any]:
    """Decompose NSAppTransportSecurity into a structured + findings view."""
    out: dict[str, Any] = {
        "global": {}, "domains": [], "findings": [],
    }
    if not ats or not isinstance(ats, dict):
        out["findings"].append({
            "rule": "ios_ats_missing",
            "severity": "info",
            "title": "NSAppTransportSecurity 미정의",
            "description": "ATS 기본 정책 적용 (HTTPS only). 명시적 정책 권장.",
            "cwe": "",
        })
        return out

    g = out["global"]
    g["arbitrary_loads"] = bool(ats.get("NSAllowsArbitraryLoads"))
    g["arbitrary_loads_in_web"] = bool(ats.get("NSAllowsArbitraryLoadsInWebContent"))
    g["arbitrary_loads_for_media"] = bool(ats.get("NSAllowsArbitraryLoadsForMedia"))
    g["allows_local_networking"] = bool(ats.get("NSAllowsLocalNetworking"))

    if g["arbitrary_loads"]:
        out["findings"].append({
            "rule": "ios_ats_arbitrary_loads",
            "severity": "high",
            "title": "NSAllowsArbitraryLoads = true (전역 ATS 비활성화)",
            "description": "전체 도메인에서 평문 HTTP 허용. MITM 위험.",
            "cwe": "CWE-319",
            "remediation": "전역 비활성화 대신 NSExceptionDomains에서 필요한 도메인만 예외 처리.",
        })
    if g["arbitrary_loads_in_web"]:
        out["findings"].append({
            "rule": "ios_ats_web_arbitrary",
            "severity": "high",
            "title": "WKWebView에서 임의 로드 허용",
            "description": "WebView 내부에서 평문 HTTP 허용. WebView를 통한 MITM 위험.",
            "cwe": "CWE-319",
        })
    if g["arbitrary_loads_for_media"]:
        out["findings"].append({
            "rule": "ios_ats_media_arbitrary",
            "severity": "medium",
            "title": "AVFoundation 미디어에서 임의 로드 허용",
            "description": "미디어 스트림에서 평문 허용.",
            "cwe": "CWE-319",
        })

    domains = ats.get("NSExceptionDomains") or {}
    if isinstance(domains, dict):
        for host, cfg in domains.items():
            if not isinstance(cfg, dict):
                continue
            entry = {
                "host": host,
                "allows_insecure_http": bool(
                    cfg.get("NSExceptionAllowsInsecureHTTPLoads")
                    or cfg.get("NSTemporaryExceptionAllowsInsecureHTTPLoads")
                ),
                "min_tls": (
                    cfg.get("NSExceptionMinimumTLSVersion")
                    or cfg.get("NSTemporaryExceptionMinimumTLSVersion")
                    or "TLSv1.2"
                ),
                "requires_forward_secrecy": bool(cfg.get(
                    "NSExceptionRequiresForwardSecrecy", True)),
                "includes_subdomains": bool(cfg.get("NSIncludesSubdomains")),
            }
            out["domains"].append(entry)
            if entry["allows_insecure_http"]:
                out["findings"].append({
                    "rule": "ios_ats_domain_cleartext",
                    "severity": "high",
                    "title": f"평문 HTTP 허용 도메인: {host}",
                    "description": "특정 도메인에 대해 ATS 평문 예외 적용됨.",
                    "cwe": "CWE-319",
                    "evidence": [host],
                })
            if entry["min_tls"] in ("TLSv1.0", "TLSv1.1"):
                out["findings"].append({
                    "rule": "ios_ats_tls_low",
                    "severity": "medium",
                    "title": f"낮은 TLS 버전 허용: {host} ({entry['min_tls']})",
                    "description": "TLS 1.0/1.1은 deprecated. 최소 TLS 1.2 권장.",
                    "cwe": "CWE-326",
                    "evidence": [host],
                })
            if not entry["requires_forward_secrecy"]:
                out["findings"].append({
                    "rule": "ios_ats_no_pfs",
                    "severity": "low",
                    "title": f"Forward secrecy 미요구: {host}",
                    "description": "PFS를 요구하지 않아 ECDHE 미지원 cipher suite 사용 가능.",
                    "cwe": "CWE-326",
                    "evidence": [host],
                })
    return out


def list_frameworks(bundle_path: Path) -> list[dict[str, Any]]:
    """List embedded frameworks under <App>.app/Frameworks/ ."""
    out: list[dict[str, Any]] = []
    fw_dir = bundle_path / "Frameworks"
    if not fw_dir.is_dir():
        return out
    for entry in fw_dir.iterdir():
        try:
            if entry.is_dir() and entry.suffix == ".framework":
                size = sum(p.stat().st_size for p in entry.rglob("*") if p.is_file())
                out.append({
                    "name": entry.name,
                    "kind": "framework",
                    "size_bytes": size,
                })
            elif entry.is_file() and entry.suffix in (".dylib", ".a"):
                out.append({
                    "name": entry.name,
                    "kind": entry.suffix.lstrip("."),
                    "size_bytes": entry.stat().st_size,
                })
        except OSError:
            continue
    return sorted(out, key=lambda d: d["name"].lower())
