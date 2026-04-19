"""Android shared library (lib/<abi>/*.so) inventory.

Walks APK zip entries directly (lib/ is in SKIP_DIR_PREFIXES so .so files
are not extracted to disk).
"""
from __future__ import annotations

import logging
import zipfile
from pathlib import Path
from typing import Any, Iterable

log = logging.getLogger(__name__)

KNOWN_ABIS = ("arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86", "mips", "mips64")


def inventory(apk_paths: Iterable[Path]) -> dict[str, Any]:
    """Return per-ABI .so listing + summary by walking APK zip entries."""
    out: dict[str, Any] = {"by_abi": {}, "abis_present": [], "total_so": 0}
    seen: set[tuple[str, str]] = set()  # (abi, name) dedupe across split APKs

    for apk_path in apk_paths:
        try:
            zf = zipfile.ZipFile(apk_path)
        except (zipfile.BadZipFile, OSError) as e:
            log.debug("inventory: cannot open %s: %s", apk_path, e)
            continue
        with zf:
            for info in zf.infolist():
                name = info.filename
                if not name.startswith("lib/") or info.is_dir():
                    continue
                parts = name.split("/", 2)
                if len(parts) < 3:
                    continue
                abi, fname = parts[1], parts[2]
                if not fname.endswith(".so"):
                    continue
                key = (abi, fname)
                if key in seen:
                    continue
                seen.add(key)
                out["by_abi"].setdefault(abi, []).append(
                    {"name": fname, "size_bytes": info.file_size}
                )
                out["total_so"] += 1

    out["abis_present"] = sorted(out["by_abi"].keys())
    return out


def deep_links(xml_root) -> list[dict[str, Any]]:
    """Inventory of deep-link-capable activities (intent-filter VIEW + BROWSABLE)."""
    if xml_root is None:
        return []
    ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
    out: list[dict[str, Any]] = []
    for activity in xml_root.iter("activity"):
        for filt in activity.findall("intent-filter"):
            actions = [a.get(f"{ANDROID_NS}name", "")
                       for a in filt.findall("action")]
            cats = [c.get(f"{ANDROID_NS}name", "")
                    for c in filt.findall("category")]
            if "android.intent.action.VIEW" not in actions:
                continue
            if "android.intent.category.BROWSABLE" not in cats:
                continue
            schemes = []
            hosts = []
            paths = []
            for d in filt.findall("data"):
                s = d.get(f"{ANDROID_NS}scheme")
                h = d.get(f"{ANDROID_NS}host")
                p = (d.get(f"{ANDROID_NS}path")
                     or d.get(f"{ANDROID_NS}pathPrefix")
                     or d.get(f"{ANDROID_NS}pathPattern"))
                if s: schemes.append(s)
                if h: hosts.append(h)
                if p: paths.append(p)
            if not schemes:
                continue
            out.append({
                "activity": activity.get(f"{ANDROID_NS}name", ""),
                "schemes": sorted(set(schemes)),
                "hosts": sorted(set(hosts)),
                "paths": sorted(set(paths)),
                "auto_verify": filt.get(f"{ANDROID_NS}autoVerify") == "true",
            })
    return out
