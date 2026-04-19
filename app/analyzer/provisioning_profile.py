"""iOS embedded.mobileprovision parser.

The .mobileprovision file is a CMS-signed envelope around a binary plist.
We strip the CMS wrapper by locating the inner <?xml ... ?> ... </plist>
block and parsing it; this works without a full PKCS#7 implementation.
"""
from __future__ import annotations

import logging
import plistlib
import re
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

PLIST_OPEN = b"<?xml"
PLIST_CLOSE = b"</plist>"


def _extract_inner_plist(blob: bytes) -> bytes | None:
    start = blob.find(PLIST_OPEN)
    end = blob.find(PLIST_CLOSE)
    if start == -1 or end == -1 or end <= start:
        return None
    return blob[start : end + len(PLIST_CLOSE)]


def parse(profile_path: Path) -> dict[str, Any]:
    """Parse one embedded.mobileprovision and return its decoded plist as dict."""
    info: dict[str, Any] = {
        "path": str(profile_path),
        "name": "", "uuid": "", "team_name": "", "team_id": "",
        "creation_date": "", "expiration_date": "",
        "platform": [], "is_xcode_managed": False,
        "provisions_all_devices": False,
        "provisioned_devices_count": 0,
        "application_identifier": "", "bundle_id": "",
        "entitlements": {},
        "errors": [],
    }
    try:
        raw = profile_path.read_bytes()
    except OSError as e:
        info["errors"].append(f"read failed: {e}")
        return info

    inner = _extract_inner_plist(raw)
    if inner is None:
        info["errors"].append("inner plist not found in CMS envelope")
        return info

    try:
        data = plistlib.loads(inner)
    except (plistlib.InvalidFileException, ValueError) as e:
        info["errors"].append(f"plist parse: {e}")
        return info
    if not isinstance(data, dict):
        info["errors"].append("plist root is not a dict")
        return info

    info["name"] = str(data.get("Name", ""))
    info["uuid"] = str(data.get("UUID", ""))
    info["team_name"] = str(data.get("TeamName", ""))
    info["team_id"] = ", ".join(data.get("TeamIdentifier", []) or [])
    info["creation_date"] = str(data.get("CreationDate", ""))
    info["expiration_date"] = str(data.get("ExpirationDate", ""))
    info["platform"] = list(data.get("Platform", []) or [])
    info["is_xcode_managed"] = bool(data.get("IsXcodeManaged", False))
    info["provisions_all_devices"] = bool(data.get("ProvisionsAllDevices", False))
    info["provisioned_devices_count"] = len(data.get("ProvisionedDevices", []) or [])
    ents = data.get("Entitlements") or {}
    if isinstance(ents, dict):
        info["entitlements"] = {k: ents.get(k) for k in sorted(ents.keys())}
        app_id = ents.get("application-identifier", "")
        info["application_identifier"] = app_id
        if "." in app_id:
            info["bundle_id"] = app_id.split(".", 1)[1]

    # Distribution type heuristic
    if info["provisions_all_devices"]:
        info["distribution_type"] = "enterprise"
    elif info["provisioned_devices_count"] > 0:
        info["distribution_type"] = "ad-hoc / development"
    elif data.get("ProvisionedDevices") is None:
        info["distribution_type"] = "app-store / distribution"
    else:
        info["distribution_type"] = "unknown"

    return info


def find_and_parse(bundle_path: Path) -> list[dict[str, Any]]:
    """Find every embedded.mobileprovision under the .app bundle and parse it."""
    out: list[dict[str, Any]] = []
    if not bundle_path.is_dir():
        return out
    for p in bundle_path.rglob("embedded.mobileprovision"):
        try:
            out.append(parse(p))
        except Exception as e:  # parse() should never raise, but be defensive
            log.warning("provisioning parse failed %s: %s", p, e)
            out.append({"path": str(p), "errors": [str(e)]})
    return out
