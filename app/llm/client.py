from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Protocol

from app.config import settings

log = logging.getLogger(__name__)


@dataclass
class LLMResponse:
    text: str
    input_tokens: int
    output_tokens: int
    stop_reason: str
    elapsed_ms: int


class LLMError(RuntimeError):
    """Raised when an LLM invocation fails or violates per-scan budget."""


class _Backend(Protocol):
    provider: str
    model_id: str
    auth_mode: str

    def invoke_raw(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        temperature: float,
    ) -> LLMResponse: ...


class LLMClient:
    """Provider-agnostic wrapper. One instance per scan, tracks call budget.

    The underlying backend is chosen at construction time from settings
    (bedrock / openai / anthropic). Callers depend only on this class.
    """

    def __init__(self, *, budget_calls: int | None = None) -> None:
        self._backend: _Backend = _make_backend()
        self._call_count = 0
        self._input_tokens = 0
        self._output_tokens = 0
        self._budget_calls = (
            budget_calls
            if budget_calls is not None
            else settings.llm_per_scan_budget_calls
        )
        log.info(
            "LLMClient ready: provider=%s model=%s auth=%s budget=%d",
            self._backend.provider,
            self._backend.model_id,
            self._backend.auth_mode,
            self._budget_calls,
        )

    @property
    def budget_calls(self) -> int:
        return self._budget_calls

    @property
    def provider(self) -> str:
        return self._backend.provider

    @property
    def model_id(self) -> str:
        return self._backend.model_id

    @property
    def call_count(self) -> int:
        return self._call_count

    @property
    def usage(self) -> dict[str, Any]:
        return {
            "calls": self._call_count,
            "input_tokens": self._input_tokens,
            "output_tokens": self._output_tokens,
            "provider": self._backend.provider,
            "auth": self._backend.auth_mode,
        }

    def invoke(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> LLMResponse:
        """Single chat turn. Raises LLMError on failure or over-budget."""
        if self._call_count >= self._budget_calls:
            raise LLMError(
                f"Per-scan LLM call budget exhausted "
                f"({self._budget_calls})"
            )

        effective_max = max_tokens or settings.llm_max_tokens
        effective_temp = (
            temperature if temperature is not None else settings.llm_temperature
        )

        started = time.monotonic()
        resp = self._backend.invoke_raw(
            system, user, max_tokens=effective_max, temperature=effective_temp
        )
        self._call_count += 1
        self._input_tokens += resp.input_tokens
        self._output_tokens += resp.output_tokens
        if resp.elapsed_ms == 0:
            # Backend didn't measure — stamp it here as a fallback.
            resp.elapsed_ms = int((time.monotonic() - started) * 1000)
        return resp

    def invoke_json(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Same as invoke(), but parses model output as JSON.

        Tolerates code-fence wrapping and trailing prose by extracting the
        first balanced {...} block when raw json.loads fails. Honors the
        response cache when enabled.
        """
        from app.llm import cache

        effective_max = max_tokens or settings.llm_max_tokens
        cache_key = cache.make_key(
            system,
            user,
            f"{self._backend.provider}:{self._backend.model_id}",
            effective_max,
        )
        cached = cache.get(cache_key)
        if cached is not None:
            log.debug("llm cache hit: %s", cache_key[:12])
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
            start = text.find("{")
            end = text.rfind("}")
            if start != -1 and end > start:
                snippet = text[start : end + 1]
                try:
                    parsed = json.loads(snippet)
                    cache.put(cache_key, parsed)
                    return parsed
                except json.JSONDecodeError as e:
                    raise LLMError(f"Model did not return valid JSON: {e}") from e
            raise LLMError("Model did not return valid JSON (no object found)")


def make_client() -> LLMClient:
    return LLMClient()


def _make_backend() -> _Backend:
    provider = (settings.llm_provider or "bedrock").strip().lower()
    if provider == "bedrock":
        from app.llm.bedrock_backend import BedrockBackend

        return BedrockBackend()
    if provider == "openai":
        from app.llm.openai_backend import OpenAIBackend

        return OpenAIBackend()
    if provider == "anthropic":
        from app.llm.anthropic_backend import AnthropicBackend

        return AnthropicBackend()
    raise LLMError(
        f"Unknown LLM provider '{provider}'. "
        "Set APKA_LLM_PROVIDER to one of: bedrock, openai, anthropic."
    )
