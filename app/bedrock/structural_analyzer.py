from __future__ import annotations

import json
import logging
from typing import Any

from app.bedrock.client import BedrockClient, BedrockError
from app.bedrock.prompts import STRUCTURAL_SYSTEM, STRUCTURAL_USER_TEMPLATE

log = logging.getLogger(__name__)


def _trim(obj: Any, limit: int) -> str:
    try:
        s = json.dumps(obj, ensure_ascii=False, indent=2)
    except (TypeError, ValueError):
        s = str(obj)
    if len(s) <= limit:
        return s
    return s[:limit] + f"\n... <truncated {len(s) - limit} bytes>"


def analyze_structure(
    *,
    platform: str,
    package: str,
    version: str,
    manifest_summary: dict[str, Any],
    exported_components: list[dict[str, Any]],
    permissions: list[str],
    pattern_hits: list[dict[str, Any]],
    client: BedrockClient,
) -> dict[str, Any]:
    """Ask Bedrock for compositional/structural vulnerabilities the SAST layer misses."""
    user = STRUCTURAL_USER_TEMPLATE.format(
        platform=platform,
        package=package or "<unknown>",
        version=version or "<unknown>",
        manifest=_trim(manifest_summary, 4000),
        components=_trim(exported_components, 3000),
        permissions=", ".join(permissions) if permissions else "<none>",
        patterns=_trim(pattern_hits, 3000),
    )

    try:
        resp = client.invoke_json(STRUCTURAL_SYSTEM, user, max_tokens=4096)
    except BedrockError as e:
        log.warning("structural analysis failed: %s", e)
        return {
            "findings": [],
            "executive_summary": f"구조적 LLM 분석 실패: {e}",
            "error": str(e),
        }

    if not isinstance(resp, dict):
        return {
            "findings": [],
            "executive_summary": "LLM이 예상하지 못한 형식을 반환했습니다.",
            "error": "bad-shape",
        }

    findings = resp.get("findings") or []
    if not isinstance(findings, list):
        findings = []
    return {
        "findings": findings,
        "executive_summary": str(resp.get("executive_summary", "")),
    }
