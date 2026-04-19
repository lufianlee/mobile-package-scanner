"""Risk scoring + MASVS / OWASP Mobile Top 10 aggregation.

Walks all per-analyzer findings on a Scan and produces:
  - severity_counts: {critical, high, medium, low, info, warning}
  - owasp_mobile:    {M1..M10: count}
  - masvs:           {control: count}
  - composite_score: 0-100 (lower = riskier)
"""
from __future__ import annotations

from typing import Any

# Severity → numeric weight (higher = riskier).
SEV_WEIGHTS = {
    "critical": 10.0, "high": 7.0, "medium": 4.0,
    "warning": 4.0,   "low": 1.5,  "info": 0.5,
}

# Map MobSF-style rule ids / fragments → OWASP Mobile category (rough heuristic).
OWASP_KEYWORDS = {
    "M1": ["debuggable", "test_only", "improper_platform"],   # platform misuse
    "M2": ["allow_backup", "world_readable", "world_writeable",
           "external_storage", "userdefaults_secret", "hardcoded"],   # insecure data storage
    "M3": ["cleartext", "ssl", "trust_all", "hostname", "ats", "nsc",
           "tls", "pin"],                                              # insecure communication
    "M4": ["jwt", "auth", "session"],                                  # auth
    "M5": ["md5", "sha1", "des", "rc4", "ecb", "pbe", "static_iv",
           "weak_hash"],                                               # weak crypto
    "M6": ["webview_jsbridge", "addjavascriptinterface",
           "webview_universal", "webview_file"],                       # input val (WebView abuse)
    "M7": ["dynamic_dex_load", "reflection", "runtime_exec",
           "exported", "task_affinity", "intent"],                     # client code quality / IPC
    "M8": ["repackag", "tamper", "root_check"],                        # code tampering
    "M9": ["debug_cert", "no_pie", "stack_canary", "no_arc",
           "obfusc"],                                                  # reverse engineering
    "M10": ["log", "stdout", "println", "nslog"],                      # extraneous functionality
}


def _classify_owasp(rule_id_or_text: str) -> str | None:
    text = (rule_id_or_text or "").lower()
    for cat, keywords in OWASP_KEYWORDS.items():
        if any(k in text for k in keywords):
            return cat
    return None


def aggregate(scan: Any) -> dict[str, Any]:
    """Produce a top-level dashboard from all populated analyzer fields."""
    sev_counts: dict[str, int] = {k: 0 for k in SEV_WEIGHTS}
    owasp: dict[str, int] = {f"M{i}": 0 for i in range(1, 11)}
    masvs: dict[str, int] = {}
    weight_sum = 0.0
    finding_count = 0

    def _take(items: list[dict], id_key: str = "rule") -> None:
        nonlocal weight_sum, finding_count
        for f in items or []:
            if not isinstance(f, dict):
                continue
            sev = (f.get("severity") or "info").lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
            weight_sum += SEV_WEIGHTS.get(sev, 0.5)
            finding_count += 1
            cat = _classify_owasp(
                str(f.get(id_key, "") or "") + " " + str(f.get("title", "") or "")
                + " " + str(f.get("message", "") or "")
            )
            if cat:
                owasp[cat] = owasp.get(cat, 0) + 1
            ms = f.get("masvs")
            if ms:
                masvs[ms] = masvs.get(ms, 0) + 1

    # Analyzer outputs
    _take(getattr(scan, "manifest_security", None))
    _take(getattr(scan, "structural_findings", None))
    _take(getattr(scan, "sensitive_apis", None))
    _take(getattr(scan, "ats_analysis", None) and scan.ats_analysis.get("findings") or [])
    _take(getattr(scan, "binary_security", None) and scan.binary_security.get("findings") or [])
    _take(getattr(scan, "network_security_config", None) and
          scan.network_security_config.get("findings") or [])
    _take(getattr(scan, "code_sast", None) and scan.code_sast.get("findings") or [],
          id_key="id")

    # Composite score: 100 → 0 as risk grows. Clamp.
    score = max(0.0, 100.0 - weight_sum * 1.5)

    return {
        "finding_count": finding_count,
        "severity_counts": sev_counts,
        "owasp_mobile": owasp,
        "masvs": masvs,
        "composite_score": round(score, 1),
    }
