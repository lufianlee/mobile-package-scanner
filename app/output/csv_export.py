"""CSV export — one finding per row across every analyzer."""
from __future__ import annotations

import csv
import io
from typing import Any


def render(scan: Any) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["section", "severity", "id", "title", "details",
                "file_path", "line", "cwe"])

    def emit(section: str, items: list[dict], id_key: str = "rule",
             title_key: str = "title", desc_key: str = "description",
             file_key: str = "", line_key: str = "") -> None:
        for it in items or []:
            if not isinstance(it, dict):
                continue
            w.writerow([
                section,
                (it.get("severity") or "info").lower(),
                str(it.get(id_key, "")),
                str(it.get(title_key, "")),
                str(it.get(desc_key, ""))[:500],
                str(it.get(file_key, "")) if file_key else "",
                str(it.get(line_key, "")) if line_key else "",
                str(it.get("cwe", "")),
            ])

    emit("manifest_security", scan.manifest_security or [])
    emit("structural_findings", scan.structural_findings or [],
         id_key="title", title_key="title", desc_key="description")
    emit("sensitive_apis", scan.sensitive_apis or [])
    emit("nsc", (scan.network_security_config or {}).get("findings", []) or [])
    emit("ats", (scan.ats_analysis or {}).get("findings", []) or [])
    emit("ios_binary", (scan.binary_security or {}).get("findings", []) or [])

    for f in (scan.code_sast or {}).get("findings", []) or []:
        for path, lines in (f.get("files") or {}).items():
            w.writerow([
                "code_sast",
                (f.get("severity") or "info").lower(),
                f.get("id", ""),
                f.get("message", ""),
                "",
                path,
                lines,
                f.get("cwe", ""),
            ])

    for s in scan.confirmed_secrets or []:
        w.writerow([
            "confirmed_secret",
            (s.get("severity") or "warning").lower(),
            s.get("llm_category") or s.get("category", ""),
            (s.get("key", "") + "=" if s.get("key") else "")
                + (s.get("masked_value") or ""),
            s.get("llm_reasoning", ""),
            s.get("file_path", ""),
            s.get("line_number", ""),
            "",
        ])

    return buf.getvalue()
