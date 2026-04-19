"""SHA-256 keyed file cache for Bedrock JSON responses.

Same (system, user, model_id, max_tokens) → same response, persisted under
data/bedrock_cache/<sha256>.json. Avoids re-paying for the same classifier
calls across re-uploads of identical APKs.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any

from app.config import settings

log = logging.getLogger(__name__)


def _cache_dir() -> Path:
    p = settings.data_dir / "bedrock_cache"
    p.mkdir(parents=True, exist_ok=True)
    return p


def make_key(system: str, user: str, model_id: str, max_tokens: int) -> str:
    h = hashlib.sha256()
    h.update(model_id.encode("utf-8"))
    h.update(b"|")
    h.update(str(max_tokens).encode("ascii"))
    h.update(b"|")
    h.update(system.encode("utf-8"))
    h.update(b"|")
    h.update(user.encode("utf-8"))
    return h.hexdigest()


def get(key: str) -> dict[str, Any] | None:
    if not settings.bedrock_cache_enabled:
        return None
    f = _cache_dir() / f"{key}.json"
    if not f.is_file():
        return None
    try:
        with f.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as e:
        log.debug("cache read failed %s: %s", key, e)
        return None


def put(key: str, payload: dict[str, Any]) -> None:
    if not settings.bedrock_cache_enabled:
        return
    f = _cache_dir() / f"{key}.json"
    tmp = f.with_suffix(".json.tmp")
    try:
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        os.replace(tmp, f)
    except OSError as e:
        log.debug("cache write failed %s: %s", key, e)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
