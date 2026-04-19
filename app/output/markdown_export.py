"""Render a Scan to Markdown for offline review / pandoc → PDF."""
from __future__ import annotations

from typing import Any

SECTION = "\n---\n\n"


def _kv_table(d: dict[str, Any]) -> str:
    rows = [f"| **{k}** | {v} |" for k, v in d.items()]
    return "| key | value |\n| --- | --- |\n" + "\n".join(rows)


def _findings_table(items: list[dict], cols: list[tuple[str, str]]) -> str:
    if not items:
        return "_(없음)_"
    header = "| " + " | ".join(c[0] for c in cols) + " |"
    sep = "| " + " | ".join("---" for _ in cols) + " |"
    rows = []
    for it in items:
        cells = []
        for _, key in cols:
            v = it.get(key, "")
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v[:5])
            cells.append(str(v).replace("|", "\\|").replace("\n", " "))
        rows.append("| " + " | ".join(cells) + " |")
    return "\n".join([header, sep, *rows])


def render(scan: Any) -> str:
    parts: list[str] = []

    parts.append(f"# APK/IPA Analyzer Report — Scan #{scan.id}")
    parts.append("")
    parts.append(_kv_table({
        "App name": scan.app_name or "-",
        "Package": scan.package_name or "-",
        "Version": scan.version or "-",
        "Platform": scan.platform.value if hasattr(scan.platform, "value") else scan.platform,
        "SHA-256": scan.sha256,
        "Size (MB)": f"{scan.size_bytes / 1048576:.2f}",
        "Status": scan.status.value if hasattr(scan.status, "value") else scan.status,
        "Created": scan.created_at,
        "Completed": scan.completed_at or "-",
    }))

    if scan.llm_summary:
        parts.append(SECTION + "## 경영진 요약 (LLM)\n\n" + scan.llm_summary)

    if scan.structural_findings:
        parts.append(SECTION + f"## 구조적 취약점 (LLM) — {len(scan.structural_findings)}건\n")
        for f in scan.structural_findings:
            parts.append(
                f"### [{f.get('severity','?')}] {f.get('title','')}  "
                f"`{f.get('cwe','')}` `{f.get('category','')}`\n"
                f"{f.get('description','')}\n\n"
                f"- **공격 시나리오**: {f.get('exploit_scenario','-')}\n"
                f"- **조치**: {f.get('remediation','-')}\n"
                f"- **증거**: {', '.join(f.get('evidence', []) or [])}\n"
            )

    if scan.confirmed_secrets:
        parts.append(SECTION + f"## 확정된 Secret/PII (LLM) — {len(scan.confirmed_secrets)}건\n")
        parts.append(_findings_table(
            [
                {
                    "category": s.get("llm_category") or s.get("category", ""),
                    "kv": (s.get("key", "") + "=" if s.get("key") else "")
                          + (s.get("value") or s.get("masked_value", "")),
                    "loc": f"{s.get('file_path','')}:{s.get('line_number','')}",
                    "sev": s.get("severity", ""),
                    "conf": s.get("llm_confidence", ""),
                }
                for s in scan.confirmed_secrets
            ],
            [("Category", "category"), ("key=value", "kv"),
             ("위치", "loc"), ("심각도", "sev"), ("신뢰도", "conf")],
        ))

    if scan.manifest_security:
        parts.append(SECTION + f"## 매니페스트·구성 보안 — {len(scan.manifest_security)}건\n")
        parts.append(_findings_table(
            scan.manifest_security,
            [("severity", "severity"), ("title", "title"),
             ("cwe", "cwe"), ("rule", "rule")],
        ))

    if scan.permissions:
        parts.append(SECTION + f"## 권한 — {len(scan.permissions)}개\n")
        parts.append(_findings_table(
            scan.permissions,
            [("name", "name"), ("level", "level"), ("info", "info"),
             ("abuse_risk", "abuse_risk")],
        ))

    if scan.code_sast and scan.code_sast.get("findings"):
        f = scan.code_sast.get("findings", [])
        parts.append(SECTION + f"## 코드 SAST — {len(f)}건 (스캔 파일 {scan.code_sast.get('files_scanned', 0)})\n")
        parts.append(_findings_table(
            f,
            [("severity", "severity"), ("message", "message"),
             ("cwe", "cwe"), ("masvs", "masvs"), ("id", "id")],
        ))

    if scan.trackers:
        parts.append(SECTION + f"## 트래커/SDK — {len(scan.trackers)}건\n")
        parts.append(_findings_table(
            scan.trackers,
            [("name", "name"), ("category", "category"), ("matched", "signatures_matched")],
        ))

    if scan.sensitive_apis:
        parts.append(SECTION + f"## 민감 API — {len(scan.sensitive_apis)}건\n")
        parts.append(_findings_table(
            scan.sensitive_apis,
            [("severity", "severity"), ("title", "title"), ("needle", "needle"), ("cwe", "cwe")],
        ))

    if scan.binary_security and scan.binary_security.get("findings"):
        bf = scan.binary_security.get("findings", [])
        parts.append(SECTION + f"## iOS Mach-O 보안 — {len(bf)}건\n")
        parts.append(_findings_table(
            bf, [("severity", "severity"), ("title", "title"), ("cwe", "cwe")],
        ))

    if scan.ats_analysis and scan.ats_analysis.get("findings"):
        atsf = scan.ats_analysis.get("findings", [])
        parts.append(SECTION + f"## App Transport Security — {len(atsf)}건\n")
        parts.append(_findings_table(
            atsf, [("severity", "severity"), ("title", "title")],
        ))

    if scan.network_indicators:
        ni = scan.network_indicators
        parts.append(SECTION + "## 하드코딩 네트워크 식별자\n")
        parts.append(f"- URLs: {len(ni.get('urls', []))}\n"
                     f"- Emails: {len(ni.get('emails', []))}\n"
                     f"- IPs: {len(ni.get('ips', []))}\n"
                     f"- Domains: {len(ni.get('domains', []))}")

    parts.append(SECTION + "## LLM 메타데이터\n```json\n"
                 + str(scan.llm_metadata) + "\n```")
    return "\n".join(parts) + "\n"
