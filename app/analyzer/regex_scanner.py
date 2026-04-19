from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

SIGNATURES_DIR = Path(__file__).resolve().parent.parent / "signatures"
MAX_LINE_LEN = 4096  # don't scan absurdly long minified lines forever


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    description: str
    pattern: re.Pattern[str]
    severity: str


@dataclass
class Candidate:
    rule_id: str
    category: str
    description: str
    severity: str
    value: str
    masked_value: str
    file_path: str
    line_number: int
    context: str
    line_text: str = ""   # the single source line containing the match
    key: str = ""         # best-effort variable / attribute name before the value


# Heuristics for extracting the key that precedes a matched value on the same line.
# Order matters — first match wins.
_KEY_PATTERNS = [
    # XML/AndroidManifest: name="key" ... value="..."
    re.compile(
        r'''name\s*=\s*["'](?P<k>[^"']+)["'][^>]*?value\s*=\s*["']?\s*$''',
        re.IGNORECASE,
    ),
    # JSON / dict literal: "key" : "
    re.compile(
        r'''["'](?P<k>[A-Za-z_][A-Za-z0-9_.\-]*)["']\s*:\s*["']?\s*$'''
    ),
    # properties / env / code assignment: key = "  | key:= " | KEY=
    re.compile(
        r'''(?P<k>[A-Za-z_][A-Za-z0-9_.\-]{0,63})\s*(?:=|:=|:)\s*["']?\s*$'''
    ),
]


def _extract_key_before(prefix: str) -> str:
    """Look for a key/identifier immediately before the value on the same line."""
    if not prefix:
        return ""
    # Limit the scan window to avoid pathological backtracking on long lines.
    window = prefix[-200:]
    for pat in _KEY_PATTERNS:
        try:
            m = pat.search(window)
        except re.error:
            continue
        if m and m.group("k"):
            return m.group("k").strip()
    return ""


def mask(value: str) -> str:
    """Mask a secret-like value: keep first 4 / last 2 chars."""
    if value is None:
        return ""
    n = len(value)
    if n <= 6:
        return "*" * n
    return f"{value[:4]}{'*' * (n - 6)}{value[-2:]}"


def load_rules() -> list[Rule]:
    rules: list[Rule] = []
    if not SIGNATURES_DIR.is_dir():
        log.warning("signatures dir missing: %s", SIGNATURES_DIR)
        return rules
    for yaml_path in sorted(SIGNATURES_DIR.glob("*.yaml")):
        try:
            with yaml_path.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError) as e:
            log.warning("cannot load %s: %s", yaml_path, e)
            continue
        for entry in data.get("rules", []) or []:
            try:
                rules.append(
                    Rule(
                        id=entry["id"],
                        category=entry["category"],
                        description=entry["description"],
                        pattern=re.compile(entry["pattern"]),
                        severity=entry.get("severity", "medium"),
                    )
                )
            except (KeyError, re.error, TypeError) as e:
                log.warning("skip bad rule in %s: %s", yaml_path.name, e)
    log.info("loaded %d secret/PII rules from %s", len(rules), SIGNATURES_DIR)
    return rules


def scan_text(text: str, file_path: str, rules: list[Rule]) -> list[Candidate]:
    """Scan text content with all rules, returning all matches as Candidates."""
    if not text or not rules:
        return []
    out: list[Candidate] = []
    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LEN:
            line = line[:MAX_LINE_LEN]
        for rule in rules:
            try:
                matches = list(rule.pattern.finditer(line))
            except re.error as e:
                log.debug("regex error rule=%s: %s", rule.id, e)
                continue
            for m in matches:
                value = m.group(0)
                value_start = m.start()
                ctx_start = max(0, lineno - 3)
                ctx_end = min(len(lines), lineno + 2)
                context = "\n".join(lines[ctx_start:ctx_end])
                key = _extract_key_before(line[:value_start])
                out.append(
                    Candidate(
                        rule_id=rule.id,
                        category=rule.category,
                        description=rule.description,
                        severity=rule.severity,
                        value=value,
                        masked_value=mask(value),
                        file_path=file_path,
                        line_number=lineno,
                        context=context[:1000],
                        line_text=line[:400],
                        key=key,
                    )
                )
    return out


def scan_strings(strings: list[str], source_label: str, rules: list[Rule]) -> list[Candidate]:
    """Scan a flat list of strings (e.g. extracted from DEX or Mach-O cstring sections)."""
    out: list[Candidate] = []
    for s in strings:
        out.extend(scan_text(s, source_label, rules))
    return out
