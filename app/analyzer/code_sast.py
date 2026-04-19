"""Code SAST runner.

Wraps libsast PatternMatcher with our curated rule packs (Android + iOS).
Emits a flat list of findings with file:line evidence; the LLM L3 layer can
correlate / re-rank these afterwards.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

SAST_RULES_DIR = Path(__file__).resolve().parent.parent / "signatures" / "sast"

ANDROID_EXTS = {".java", ".kt", ".smali"}
IOS_EXTS = {".swift", ".m", ".mm", ".h"}


def _files_for(platform: str, root: Path) -> list[str]:
    exts = ANDROID_EXTS if platform == "android" else IOS_EXTS
    out: list[str] = []
    if not root.is_dir():
        return out
    for p in root.rglob("*"):
        try:
            if p.is_file() and p.suffix.lower() in exts:
                out.append(str(p))
        except OSError:
            continue
    return out


def run_sast(platform: str, root: Path) -> dict[str, Any]:
    """Run libsast pattern matcher over extracted code under `root`.

    Returns:
        {
          "findings": [
            {"id": ..., "message": ..., "severity": ..., "cwe": ...,
             "files": {"path/to/file": "12,45,90"}}
          ],
          "files_scanned": int,
          "errors": [...],
        }
    """
    rule_file = SAST_RULES_DIR / ("android.yaml" if platform == "android" else "ios.yaml")
    result: dict[str, Any] = {"findings": [], "files_scanned": 0, "errors": []}

    if not rule_file.is_file():
        result["errors"].append(f"missing rules file: {rule_file}")
        return result

    files = _files_for(platform, root)
    result["files_scanned"] = len(files)
    if not files:
        return result

    try:
        from libsast import Scanner
    except ImportError as e:
        result["errors"].append(f"libsast import failed: {e}")
        return result

    options = {
        "match_rules": str(rule_file),
        "show_progress": False,
        "alternative_path": "",
    }
    try:
        scanner = Scanner(options, files)
        raw = scanner.scan() or {}
    except Exception as e:
        log.warning("libsast scan failed: %s", e)
        result["errors"].append(f"libsast scan: {e}")
        return result

    pattern_matches = (raw.get("pattern_matcher") or {}) if isinstance(raw, dict) else {}
    for rule_id, rule_data in pattern_matches.items():
        if not isinstance(rule_data, dict):
            continue
        meta = rule_data.get("metadata", {}) or {}
        files_dict = rule_data.get("files", {}) or {}
        # Normalize file paths (strip the workdir prefix to keep them readable)
        rel_files: dict[str, str] = {}
        for fpath, lines in files_dict.items():
            try:
                rel = str(Path(fpath).relative_to(root))
            except (ValueError, RuntimeError):
                rel = str(fpath)
            line_str = (
                lines.get("match_lines") or lines.get("match_string") or ""
                if isinstance(lines, dict) else str(lines)
            )
            if isinstance(line_str, list):
                line_str = ",".join(str(x) for x in line_str)
            rel_files[rel] = str(line_str)

        result["findings"].append({
            "id": rule_id,
            "message": rule_data.get("message", ""),
            "severity": rule_data.get("severity", "info"),
            "cwe": meta.get("cwe", ""),
            "owasp_mobile": meta.get("owasp-mobile", ""),
            "masvs": meta.get("masvs", ""),
            "files": rel_files,
        })
    return result
