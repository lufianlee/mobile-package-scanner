from __future__ import annotations

import json
import logging
from dataclasses import asdict
from typing import Any

from app.analyzer.regex_scanner import Candidate
from app.bedrock.client import BedrockClient, BedrockError
from app.bedrock.prompts import (
    SECRET_CLASSIFIER_SYSTEM,
    SECRET_CLASSIFIER_USER_TEMPLATE,
)
from app.config import settings

log = logging.getLogger(__name__)


def _candidate_payload(idx: int, c: Candidate) -> dict[str, Any]:
    return {
        "id": str(idx),
        "rule_id": c.rule_id,
        "category": c.category,
        "file": c.file_path,
        "line": c.line_number,
        "masked_value": c.masked_value,
        "value_length": len(c.value or ""),
        "context": (c.context or "")[:500],
    }


def classify_candidates(
    candidates: list[Candidate],
    client: BedrockClient,
) -> list[dict[str, Any]]:
    """Filter L1+L2 candidates via Bedrock. Returns confirmed-real candidates only.

    On per-batch LLM failure: that batch is preserved with is_real=None and the
    error reason — so analysts can review degraded output instead of losing it.
    Raw values are NEVER stored in the returned dicts (`value` key is dropped).
    """
    if not candidates:
        return []

    confirmed: list[dict[str, Any]] = []
    batch_size = max(1, settings.bedrock_classifier_batch_size)

    for batch_start in range(0, len(candidates), batch_size):
        batch = candidates[batch_start : batch_start + batch_size]
        payload = [_candidate_payload(batch_start + i, c) for i, c in enumerate(batch)]
        user = SECRET_CLASSIFIER_USER_TEMPLATE.format(
            n=len(batch),
            candidates_json=json.dumps(payload, ensure_ascii=False, indent=2),
        )

        try:
            resp = client.invoke_json(SECRET_CLASSIFIER_SYSTEM, user)
        except BedrockError as e:
            log.warning(
                "secret classifier batch %d-%d failed: %s; preserving as degraded",
                batch_start, batch_start + len(batch), e,
            )
            for c in batch:
                d = asdict(c)
                d["is_real"] = None
                d["llm_confidence"] = None
                d["llm_reasoning"] = f"LLM unavailable: {e}"
                confirmed.append(d)
            continue

        results = resp.get("results", []) if isinstance(resp, dict) else []
        by_id: dict[str, dict[str, Any]] = {
            str(r.get("id")): r
            for r in results
            if isinstance(r, dict) and "id" in r
        }

        for i, cand in enumerate(batch):
            cid = str(batch_start + i)
            verdict = by_id.get(cid)
            if not verdict:
                continue
            if not verdict.get("is_real"):
                continue
            d = asdict(cand)
            d["is_real"] = True
            d["llm_category"] = verdict.get("category", cand.category)
            d["llm_confidence"] = verdict.get("confidence")
            d["llm_reasoning"] = verdict.get("reasoning", "")
            confirmed.append(d)

    return confirmed
