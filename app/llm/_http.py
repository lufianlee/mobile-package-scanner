"""Minimal stdlib HTTP helper for OpenAI / Anthropic backends.

Uses urllib.request to avoid pulling in an extra HTTP client dep. Returns
(status, parsed_json) and surfaces HTTP errors with response body so failures
are debuggable without shell-level wiretapping.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any

from app.llm.client import LLMError

log = logging.getLogger(__name__)


def post_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    *,
    timeout: float,
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("content-type", "application/json")
    req.add_header("accept", "application/json")
    for k, v in headers.items():
        req.add_header(k, v)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        log.warning("HTTP %s from %s: %s", e.code, url, err_body[:500])
        raise LLMError(
            f"HTTP {e.code} from {url}: "
            f"{err_body[:300] if err_body else e.reason}"
        ) from e
    except urllib.error.URLError as e:
        raise LLMError(f"Network error calling {url}: {e.reason}") from e

    if status >= 400:
        raise LLMError(f"HTTP {status} from {url}: {body[:300]}")

    try:
        return json.loads(body)
    except json.JSONDecodeError as e:
        raise LLMError(f"Non-JSON response from {url}: {body[:300]}") from e
