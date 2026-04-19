"""Android shared library (lib/<abi>/*.so) inventory."""
from __future__ import annotations

from pathlib import Path
from typing import Any


KNOWN_ABIS = ("arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86", "mips", "mips64")


def inventory(extract_root: Path) -> dict[str, Any]:
    """Return per-ABI .so listing + summary."""
    out: dict[str, Any] = {"by_abi": {abi: [] for abi in KNOWN_ABIS},
                          "abis_present": [], "total_so": 0}
    if not extract_root.is_dir():
        return out
    lib_root = next((p for p in extract_root.rglob("lib") if p.is_dir()), None)
    if lib_root is None:
        return out

    for abi_dir in lib_root.iterdir():
        if not abi_dir.is_dir():
            continue
        abi = abi_dir.name
        sos = []
        for so in abi_dir.rglob("*.so"):
            try:
                sos.append({"name": so.name, "size_bytes": so.stat().st_size})
            except OSError:
                continue
        if sos:
            out["by_abi"].setdefault(abi, []).extend(sos)
            out["abis_present"].append(abi)
            out["total_so"] += len(sos)

    out["abis_present"] = sorted(set(out["abis_present"]))
    # Drop empty abi keys
    out["by_abi"] = {k: v for k, v in out["by_abi"].items() if v}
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
