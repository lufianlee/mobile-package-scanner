"""Refresh `app/signatures/trackers_db.json` from Exodus Privacy.

The Exodus public API returns regex code/network signatures per tracker. We
normalize these to substring patterns (our matcher uses `in` containment) and
merge with the existing curated baseline so handcurated entries survive.
"""
from __future__ import annotations

import json
import logging
import re
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

try:
    import certifi
    _SSL_CTX = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    _SSL_CTX = ssl.create_default_context()

log = logging.getLogger(__name__)

EXODUS_API = "https://reports.exodus-privacy.eu.org/api/trackers"
DB_PATH = Path(__file__).resolve().parent.parent / "signatures" / "trackers_db.json"
HTTP_TIMEOUT = 30
MIN_SIGNATURE_LEN = 4


def _http_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "apka-updater/1.0"})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=_SSL_CTX) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status} from {url}")
        return resp.read()


def fetch_exodus() -> dict:
    """Fetch the full Exodus tracker DB."""
    try:
        body = _http_get(EXODUS_API)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise RuntimeError(f"Exodus fetch failed: {e}") from e
    try:
        return json.loads(body)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Exodus response is not JSON: {e}") from e


def _normalize_pattern(raw: str) -> list[str]:
    """Convert one Exodus regex pattern into substring-friendly fragments.

    Exodus signatures are Python regex strings. Our matcher uses literal
    substring containment, so we:
      - split on `|` (alternation) — each branch becomes one fragment
      - drop anchors (^, $)
      - unescape common meta (\\.  → . , \\\\ → '')
      - drop fragments shorter than MIN_SIGNATURE_LEN
      - drop fragments still containing un-tameable regex meta
    """
    if not raw or not isinstance(raw, str):
        return []
    fragments: list[str] = []
    for branch in raw.split("|"):
        b = branch.strip()
        if not b:
            continue
        b = b.lstrip("^").rstrip("$")
        b = b.replace(r"\.", ".").replace(r"\\", "")
        # Reject branches containing regex constructs we can't safely strip.
        if any(c in b for c in ("(", ")", "[", "]", "?", "+", "*", "{", "}")):
            continue
        if len(b) >= MIN_SIGNATURE_LEN:
            fragments.append(b)
    # Dedup, preserve insertion order
    seen: set[str] = set()
    out: list[str] = []
    for f in fragments:
        if f in seen:
            continue
        seen.add(f)
        out.append(f)
    return out


def _normalize_category(cats: list | None) -> str:
    if not cats:
        return "tracking"
    first = str(cats[0]).lower()
    # collapse common Exodus labels
    return {
        "advertisement": "advertising",
        "analytics": "analytics",
        "crash reporting": "crash",
        "identification": "attribution",
        "location": "location",
        "profiling": "analytics",
    }.get(first, first or "tracking")


def transform_exodus(payload: dict) -> list[dict]:
    """Map the Exodus payload onto our internal tracker schema."""
    trackers_raw = payload.get("trackers") or {}
    out: list[dict] = []

    if isinstance(trackers_raw, dict):
        items = trackers_raw.items()
    elif isinstance(trackers_raw, list):
        items = ((str(i), t) for i, t in enumerate(trackers_raw))
    else:
        return out

    for tid, tracker in items:
        if not isinstance(tracker, dict):
            continue
        sigs: list[str] = []
        sigs.extend(_normalize_pattern(tracker.get("code_signature", "")))
        sigs.extend(_normalize_pattern(tracker.get("network_signature", "")))
        # Dedup again across both fields
        sigs = sorted(set(sigs))
        if not sigs:
            continue
        out.append({
            "id": f"exodus_{tid}",
            "name": tracker.get("name", "Unknown"),
            "category": _normalize_category(tracker.get("categories")),
            "signatures": sigs,
            "_source": "exodus",
            "_exodus_id": tid,
        })
    return out


def update(*, dry_run: bool = False) -> dict:
    """Fetch Exodus and merge into the on-disk DB. Returns a summary."""
    log.info("fetching trackers from Exodus…")
    payload = fetch_exodus()
    new_entries = transform_exodus(payload)

    existing: list[dict] = []
    if DB_PATH.is_file():
        try:
            existing = json.loads(DB_PATH.read_text(encoding="utf-8")).get("trackers", [])
        except (OSError, json.JSONDecodeError) as e:
            log.warning("existing tracker DB unreadable, starting fresh: %s", e)

    by_id: dict[str, dict] = {t["id"]: t for t in existing if isinstance(t, dict)}
    added = 0
    updated = 0
    for entry in new_entries:
        if entry["id"] in by_id:
            updated += 1
        else:
            added += 1
        by_id[entry["id"]] = entry

    merged = sorted(by_id.values(), key=lambda t: (t.get("name") or "").lower())

    summary = {
        "exodus_count": len(new_entries),
        "added": added,
        "updated": updated,
        "total_after": len(merged),
        "dry_run": dry_run,
        "path": str(DB_PATH),
    }

    if dry_run:
        log.info("dry-run: would write %d trackers", len(merged))
        return summary

    db = {
        "_attribution": (
            "Curated baseline (vendor-prefixed IDs) + sync from Exodus Privacy "
            "(https://exodus-privacy.eu.org). Patterns reduced to substring fragments."
        ),
        "_updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "_source": "exodus",
        "trackers": merged,
    }
    tmp = DB_PATH.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(db, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(DB_PATH)
    log.info(
        "tracker DB updated: +%d new / %d refreshed / total %d",
        added, updated, len(merged),
    )
    return summary
