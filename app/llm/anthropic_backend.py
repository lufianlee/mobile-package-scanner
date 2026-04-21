from __future__ import annotations

import logging
import time

from app.config import settings
from app.llm._http import post_json
from app.llm.client import LLMError, LLMResponse

log = logging.getLogger(__name__)


class AnthropicBackend:
    """Anthropic Messages API backend.

    Endpoint: POST {base_url}/v1/messages
    Docs: https://docs.anthropic.com/en/api/messages
    Auth header: x-api-key (NOT Bearer).
    """

    provider = "anthropic"
    auth_mode = "api_key"

    def __init__(self) -> None:
        key = (settings.anthropic_api_key or "").strip()
        if not key:
            raise LLMError(
                "APKA_ANTHROPIC_API_KEY is not set; "
                "required for llm_provider=anthropic"
            )
        self._api_key = key
        self._base_url = settings.anthropic_base_url.rstrip("/")
        self._api_version = settings.anthropic_api_version
        self.model_id = settings.anthropic_model

    def invoke_raw(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        temperature: float,
    ) -> LLMResponse:
        payload: dict[str, object] = {
            "model": self.model_id,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": [{"role": "user", "content": user}],
        }
        if system:
            payload["system"] = system

        headers = {
            "x-api-key": self._api_key,
            "anthropic-version": self._api_version,
        }

        started = time.monotonic()
        resp = post_json(
            f"{self._base_url}/v1/messages",
            payload,
            headers,
            timeout=settings.llm_timeout_seconds,
        )
        elapsed_ms = int((time.monotonic() - started) * 1000)

        try:
            parts = [
                blk.get("text", "")
                for blk in (resp.get("content") or [])
                if isinstance(blk, dict) and blk.get("type") == "text"
            ]
            text = "".join(parts)
            usage = resp.get("usage") or {}
            in_t = int(usage.get("input_tokens", 0) or 0)
            out_t = int(usage.get("output_tokens", 0) or 0)
            stop = str(resp.get("stop_reason", "") or "")
        except (KeyError, TypeError, ValueError) as e:
            raise LLMError(f"Anthropic response parse failed: {e}") from e

        return LLMResponse(
            text=text,
            input_tokens=in_t,
            output_tokens=out_t,
            stop_reason=stop,
            elapsed_ms=elapsed_ms,
        )
