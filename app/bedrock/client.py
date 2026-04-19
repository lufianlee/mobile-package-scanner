from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.config import settings

log = logging.getLogger(__name__)


@dataclass
class BedrockResponse:
    text: str
    input_tokens: int
    output_tokens: int
    stop_reason: str
    elapsed_ms: int


class BedrockError(RuntimeError):
    """Raised when a Bedrock invocation fails or violates per-scan budget."""


class BedrockClient:
    """Thin Converse-API wrapper. One instance per scan, tracks call budget.

    Designed to keep the surface area tiny (`invoke_json`) so the underlying
    backend can later be swapped (Strands, AgentCore, ...) without touching
    callers.
    """

    def __init__(self) -> None:
        cfg = Config(
            region_name=settings.bedrock_region,
            retries={
                "max_attempts": settings.bedrock_max_retries,
                "mode": "adaptive",
            },
            read_timeout=settings.bedrock_timeout_seconds,
            connect_timeout=10,
        )
        try:
            self._client = boto3.client("bedrock-runtime", config=cfg)
        except (BotoCoreError, ClientError) as e:
            raise BedrockError(f"Failed to construct boto3 bedrock-runtime: {e}") from e

        self._call_count = 0
        self._input_tokens = 0
        self._output_tokens = 0
        # boto3 (>=1.40) automatically uses bearer-token auth for Bedrock when
        # AWS_BEARER_TOKEN_BEDROCK is set; otherwise it falls back to SigV4
        # via the standard credential resolution chain (IAM Role / AWS_PROFILE / env).
        self._auth_mode = (
            "bearer_token"
            if os.environ.get("AWS_BEARER_TOKEN_BEDROCK")
            else "sigv4"
        )
        log.info(
            "BedrockClient ready: region=%s model=%s auth=%s",
            settings.bedrock_region,
            settings.bedrock_model_id,
            self._auth_mode,
        )

    @property
    def call_count(self) -> int:
        return self._call_count

    @property
    def usage(self) -> dict[str, Any]:
        return {
            "calls": self._call_count,
            "input_tokens": self._input_tokens,
            "output_tokens": self._output_tokens,
            "auth": self._auth_mode,
        }

    def invoke(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> BedrockResponse:
        """Single Converse-API turn. Raises BedrockError on failure or over-budget."""
        if self._call_count >= settings.bedrock_per_scan_budget_calls:
            raise BedrockError(
                f"Per-scan Bedrock call budget exhausted "
                f"({settings.bedrock_per_scan_budget_calls})"
            )

        params: dict[str, Any] = {
            "modelId": settings.bedrock_model_id,
            "messages": [{"role": "user", "content": [{"text": user}]}],
            "inferenceConfig": {
                "maxTokens": max_tokens or settings.bedrock_max_tokens,
                "temperature": (
                    temperature if temperature is not None
                    else settings.bedrock_temperature
                ),
            },
        }
        if system:
            params["system"] = [{"text": system}]

        started = time.monotonic()
        try:
            resp = self._client.converse(**params)
        except (ClientError, BotoCoreError) as e:
            log.warning("Bedrock converse failed: %s", e)
            raise BedrockError(str(e)) from e

        self._call_count += 1
        elapsed_ms = int((time.monotonic() - started) * 1000)

        try:
            msg = resp["output"]["message"]
            parts = [
                blk.get("text", "")
                for blk in msg.get("content", [])
                if isinstance(blk, dict) and "text" in blk
            ]
            text = "".join(parts)
            usage = resp.get("usage", {}) or {}
            in_t = int(usage.get("inputTokens", 0) or 0)
            out_t = int(usage.get("outputTokens", 0) or 0)
            self._input_tokens += in_t
            self._output_tokens += out_t
            return BedrockResponse(
                text=text,
                input_tokens=in_t,
                output_tokens=out_t,
                stop_reason=str(resp.get("stopReason", "")),
                elapsed_ms=elapsed_ms,
            )
        except (KeyError, TypeError, ValueError) as e:
            log.exception("Bedrock response parse failed (elapsed=%dms)", elapsed_ms)
            raise BedrockError(f"Bedrock response parse failed: {e}") from e

    def invoke_json(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Same as invoke(), but parses the model output as JSON.

        Tolerates code-fence wrapping and trailing prose by extracting the
        first balanced {...} block when raw json.loads fails. Honors the
        Bedrock cache when enabled.
        """
        from app.bedrock import cache  # local import to avoid cycles

        effective_max = max_tokens or settings.bedrock_max_tokens
        cache_key = cache.make_key(
            system, user, settings.bedrock_model_id, effective_max
        )
        cached = cache.get(cache_key)
        if cached is not None:
            log.debug("bedrock cache hit: %s", cache_key[:12])
            return cached

        resp = self.invoke(system, user, max_tokens=max_tokens)
        text = (resp.text or "").strip()
        if text.startswith("```"):
            text = text.strip("`").strip()
            if text.lower().startswith("json"):
                text = text[4:].strip()
        try:
            parsed = json.loads(text)
            cache.put(cache_key, parsed)
            return parsed
        except json.JSONDecodeError:
            # Fallback: locate first balanced JSON object
            start = text.find("{")
            end = text.rfind("}")
            if start != -1 and end > start:
                snippet = text[start : end + 1]
                try:
                    parsed = json.loads(snippet)
                    cache.put(cache_key, parsed)
                    return parsed
                except json.JSONDecodeError as e:
                    raise BedrockError(
                        f"Model did not return valid JSON: {e}"
                    ) from e
            raise BedrockError("Model did not return valid JSON (no object found)")
