"""Android strings.xml resource extraction.

Walks res/values*/strings.xml across all extracted APK splits and aggregates
key→value pairs. Surfaces strings whose KEY name suggests a secret
(api_key, token, password, ...) so they can feed the regex_scanner separately.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

log = logging.getLogger(__name__)

# Key-name heuristics for "looks like a secret"
SECRET_KEY_RE = re.compile(
    r"(?:^|[_\.])(?:"
    r"api[_\.]?key|secret|token|password|passwd|pwd|"
    r"client[_\.]?secret|access[_\.]?token|refresh[_\.]?token|"
    r"auth[_\.]?key|signing[_\.]?key|private[_\.]?key|"
    r"firebase|google[_\.]?app[_\.]?id|gcm[_\.]?defaultSenderId|"
    r"app[_\.]?id|app[_\.]?key"
    r")(?:[_\.]|$)",
    re.IGNORECASE,
)


def find_strings_xml(extract_root: Path) -> list[Path]:
    out: list[Path] = []
    if not extract_root.is_dir():
        return out
    for p in extract_root.rglob("strings.xml"):
        try:
            if p.is_file() and "/values" in str(p):
                out.append(p)
        except OSError:
            continue
    return out


def parse_one(xml_path: Path) -> dict[str, str]:
    """Return {name: text} from one strings.xml; tolerant of partial parses."""
    out: dict[str, str] = {}
    try:
        tree = ET.parse(xml_path)
    except (ET.ParseError, OSError) as e:
        log.debug("strings.xml parse failed %s: %s", xml_path, e)
        return out
    root = tree.getroot()
    for el in root.findall("string"):
        name = el.get("name")
        if not name:
            continue
        text = el.text or ""
        out[name] = text.strip()
    return out


def analyze(extract_root: Path) -> dict[str, Any]:
    """Return aggregated strings.xml data + suspicious-key candidates."""
    files = find_strings_xml(extract_root)
    all_pairs: list[dict[str, str]] = []
    suspicious: list[dict[str, str]] = []
    for p in files:
        try:
            rel = str(p.relative_to(extract_root))
        except ValueError:
            rel = str(p)
        pairs = parse_one(p)
        for k, v in pairs.items():
            entry = {"file": rel, "key": k, "value": v}
            all_pairs.append(entry)
            if SECRET_KEY_RE.search(k):
                suspicious.append(entry)
    return {
        "files": [str(f) for f in files],
        "total_strings": len(all_pairs),
        "suspicious_keys": suspicious,
        # full key-value table can be big; cap for storage
        "sample": all_pairs[:200],
    }
