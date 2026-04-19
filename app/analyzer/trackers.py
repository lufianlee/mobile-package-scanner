"""Tracker / SDK detection.

Loads its DB from `app/signatures/trackers_db.json` so it can be expanded
without code changes. Match strategy: substring scan over a string corpus
(typically DEX printable strings + extracted file paths).
"""
from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Iterable

log = logging.getLogger(__name__)

DB_PATH = Path(__file__).resolve().parent.parent / "signatures" / "trackers_db.json"


@lru_cache(maxsize=1)
def _load_db() -> list[dict]:
    try:
        with DB_PATH.open("r", encoding="utf-8") as f:
            data = json.load(f)
        trackers = data.get("trackers") or []
        if not isinstance(trackers, list):
            return []
        return trackers
    except (OSError, json.JSONDecodeError) as e:
        log.warning("trackers DB load failed (%s): %s", DB_PATH, e)
        return []


def detect(corpus: Iterable[str]) -> list[dict]:
    """Scan a stream of strings for tracker hits."""
    text_blob = "\n".join(s for s in corpus if s)
    if not text_blob:
        return []
    out: list[dict] = []
    for tracker in _load_db():
        sigs = tracker.get("signatures") or []
        hits = [s for s in sigs if isinstance(s, str) and s in text_blob]
        if hits:
            out.append({
                "id": tracker.get("id", ""),
                "name": tracker.get("name", ""),
                "category": tracker.get("category", ""),
                "signatures_matched": hits,
            })
    return out
