"""Refresh SAST rule packs from configured upstream URLs.

Default source: MobSF (GPL-3.0). Each downloaded file is prefixed with an
attribution header so the GPL provenance is visible in-tree. The local code
SAST loader auto-discovers any `signatures/sast/*.yaml` so newly fetched
files take effect on the next scan with no further wiring.
"""
from __future__ import annotations

import logging
import ssl
import urllib.error
import urllib.request
from pathlib import Path

try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    _SSL_CTX = ssl.create_default_context()

log = logging.getLogger(__name__)

MOBSF_BASE = (
    "https://raw.githubusercontent.com/MobSF/Mobile-Security-Framework-MobSF/master"
)

# Pack name → list of (filename to write, upstream URL).
PACKS: dict[str, list[tuple[str, str]]] = {
    "android": [
        ("mobsf_android_rules.yaml",
         f"{MOBSF_BASE}/mobsf/StaticAnalyzer/views/android/rules/android_rules.yaml"),
        ("mobsf_android_apis.yaml",
         f"{MOBSF_BASE}/mobsf/StaticAnalyzer/views/android/rules/android_apis.yaml"),
        ("mobsf_android_permissions.yaml",
         f"{MOBSF_BASE}/mobsf/StaticAnalyzer/views/android/rules/android_permissions.yaml"),
    ],
    "ios": [
        ("mobsf_swift_rules.yaml",
         f"{MOBSF_BASE}/mobsf/StaticAnalyzer/views/ios/rules/swift_rules.yaml"),
        ("mobsf_objective_c_rules.yaml",
         f"{MOBSF_BASE}/mobsf/StaticAnalyzer/views/ios/rules/objective_c_rules.yaml"),
    ],
    "niap": [
        ("mobsf_android_niap.yaml",
         f"{MOBSF_BASE}/mobsf/StaticAnalyzer/views/android/rules/android_niap.yaml"),
    ],
}

ATTRIBUTION = (
    "# THIS FILE IS SYNCED FROM AN UPSTREAM SOURCE BY `apka update-rules`.\n"
    "# Source: Mobile Security Framework (MobSF) — https://github.com/MobSF/Mobile-Security-Framework-MobSF\n"
    "# License: GPL-3.0. The original copyright remains with the MobSF authors.\n"
    "# Do not edit — local rules belong in android.yaml / ios.yaml / etc.\n"
)

SAST_DIR = Path(__file__).resolve().parent.parent / "signatures" / "sast"
HTTP_TIMEOUT = 30


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "apka-updater/1.0"})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=_SSL_CTX) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}")
        return resp.read()


def update(pack: str = "all", *, dry_run: bool = False) -> dict:
    """Fetch & write rule files. `pack` ∈ {android, ios, niap, all}."""
    if pack == "all":
        targets = [item for items in PACKS.values() for item in items]
    elif pack in PACKS:
        targets = PACKS[pack]
    else:
        raise ValueError(f"unknown pack: {pack}")

    SAST_DIR.mkdir(parents=True, exist_ok=True)
    written: list[dict] = []
    failed: list[dict] = []

    for filename, url in targets:
        try:
            content = _fetch(url)
        except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as e:
            log.warning("fetch failed %s: %s", url, e)
            failed.append({"url": url, "error": str(e)})
            continue

        out_path = SAST_DIR / filename
        if dry_run:
            written.append({"file": filename, "bytes": len(content), "dry_run": True})
            continue

        body = ATTRIBUTION.encode("utf-8") + b"\n" + content
        tmp = out_path.with_suffix(out_path.suffix + ".tmp")
        tmp.write_bytes(body)
        tmp.replace(out_path)
        written.append({"file": filename, "bytes": len(content)})
        log.info("updated %s (%d bytes)", filename, len(content))

    return {
        "pack": pack,
        "written": written,
        "failed": failed,
        "dry_run": dry_run,
        "dir": str(SAST_DIR),
    }
