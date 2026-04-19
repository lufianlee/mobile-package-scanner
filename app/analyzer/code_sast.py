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


def _resolve_rule_files(platform: str) -> list[Path]:
    """Pick rule packs by glob pattern so freshly synced files are auto-included.

    Selection rules (case-insensitive on filename):
      - Android: any 'android*.yaml' or 'mobsf_android*.yaml'
      - iOS:     any 'ios*.yaml', 'swift*.yaml', 'objective_c*.yaml',
                 'mobsf_swift*.yaml', 'mobsf_objective_c*.yaml'
      - Always:  niap*.yaml  (NIAP/DoD compliance rules)
    """
    if not SAST_RULES_DIR.is_dir():
        return []
    out: list[Path] = []
    if platform == "android":
        for pat in ("android*.yaml", "mobsf_android*.yaml"):
            out.extend(SAST_RULES_DIR.glob(pat))
    elif platform == "ios":
        for pat in ("ios*.yaml", "swift*.yaml", "objective_c*.yaml",
                    "mobsf_swift*.yaml", "mobsf_objective_c*.yaml"):
            out.extend(SAST_RULES_DIR.glob(pat))
    out.extend(SAST_RULES_DIR.glob("niap*.yaml"))
    # Dedup while preserving order
    seen: set[Path] = set()
    deduped: list[Path] = []
    for p in out:
        if p in seen or not p.is_file():
            continue
        seen.add(p)
        deduped.append(p)
    return deduped


def run_sast(platform: str, root: Path) -> dict[str, Any]:
    """Run libsast pattern matcher over extracted code under `root`.

    Returns:
        {
          "findings": [
            {"id": ..., "message": ..., "severity": ..., "cwe": ...,
             "files": {"path/to/file": "12,45,90"}}
          ],
          "files_scanned": int,
          "rule_packs": [...],
          "errors": [...],
        }
    """
    rule_files = _resolve_rule_files(platform)
    result: dict[str, Any] = {
        "findings": [], "files_scanned": 0,
        "rule_packs": [str(p.name) for p in rule_files], "errors": [],
    }

    if not rule_files:
        result["errors"].append("no rule files found")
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

    pattern_matches: dict[str, Any] = {}
    for rule_file in rule_files:
        options = {
            "match_rules": str(rule_file),
            "show_progress": False,
            "alternative_path": "",
        }
        try:
            scanner = Scanner(options, files)
            raw = scanner.scan() or {}
        except Exception as e:
            log.warning("libsast scan failed (%s): %s", rule_file.name, e)
            result["errors"].append(f"libsast scan {rule_file.name}: {e}")
            continue
        pm = (raw.get("pattern_matcher") or {}) if isinstance(raw, dict) else {}
        for k, v in pm.items():
            pattern_matches[k] = v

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
