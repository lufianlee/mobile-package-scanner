from __future__ import annotations

import logging
import time

from app.config import settings
from app.llm._http import post_json
from app.llm.client import LLMError, LLMResponse

log = logging.getLogger(__name__)


class OpenAIBackend:
    """OpenAI Chat Completions backend.

    Endpoint: POST {base_url}/chat/completions
    Docs: https://platform.openai.com/docs/api-reference/chat

    Uses `response_format=json_object` to strongly hint JSON output, matching
    the classifier/structural prompts that already require pure JSON.
    """

    provider = "openai"
    auth_mode = "api_key"

    def __init__(self) -> None:
        key = (settings.openai_api_key or "").strip()
        if not key:
            raise LLMError(
                "APKA_OPENAI_API_KEY is not set; required for llm_provider=openai"
            )
        self._api_key = key
        self._base_url = settings.openai_base_url.rstrip("/")
        self.model_id = settings.openai_model

    def invoke_raw(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        temperature: float,
    ) -> LLMResponse:
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": user})

        payload = {
            "model": self.model_id,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "response_format": {"type": "json_object"},
        }
        headers = {"authorization": f"Bearer {self._api_key}"}

        started = time.monotonic()
        try:
            resp = post_json(
                f"{self._base_url}/chat/completions",
                payload,
                headers,
                timeout=settings.llm_timeout_seconds,
            )
        except LLMError:
            # response_format=json_object is rejected by some compat models.
            # Retry once without it so users can point APKA_OPENAI_BASE_URL
            # at Azure / proxy gateways that don't implement that flag.
            log.info("retrying OpenAI call without response_format")
            payload.pop("response_format", None)
            resp = post_json(
                f"{self._base_url}/chat/completions",
                payload,
                headers,
                timeout=settings.llm_timeout_seconds,
            )
        elapsed_ms = int((time.monotonic() - started) * 1000)

        try:
            choice = (resp.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            text = msg.get("content") or ""
            stop = str(choice.get("finish_reason", "") or "")
            usage = resp.get("usage") or {}
            in_t = int(usage.get("prompt_tokens", 0) or 0)
            out_t = int(usage.get("completion_tokens", 0) or 0)
        except (KeyError, TypeError, ValueError) as e:
            raise LLMError(f"OpenAI response parse failed: {e}") from e

        return LLMResponse(
            text=text,
            input_tokens=in_t,
            output_tokens=out_t,
            stop_reason=stop,
            elapsed_ms=elapsed_ms,
        )
