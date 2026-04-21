from __future__ import annotations

import logging
import os
import time
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.config import settings
from app.llm.client import LLMError, LLMResponse

log = logging.getLogger(__name__)


class BedrockBackend:
    """AWS Bedrock Converse-API backend.

    Auth resolution (boto3 default chain, boto3 >= 1.40):
      - AWS_BEARER_TOKEN_BEDROCK set  → bearer-token auth (dev friendly)
      - otherwise                      → SigV4 via IAM Role / AWS_PROFILE / env
    """

    provider = "bedrock"

    def __init__(self) -> None:
        self.model_id = settings.bedrock_model_id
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
            raise LLMError(f"Failed to construct boto3 bedrock-runtime: {e}") from e

        self.auth_mode = (
            "bearer_token"
            if os.environ.get("AWS_BEARER_TOKEN_BEDROCK")
            else "sigv4"
        )

    def invoke_raw(
        self,
        system: str,
        user: str,
        *,
        max_tokens: int,
        temperature: float,
    ) -> LLMResponse:
        params: dict[str, Any] = {
            "modelId": self.model_id,
            "messages": [{"role": "user", "content": [{"text": user}]}],
            "inferenceConfig": {
                "maxTokens": max_tokens,
                "temperature": temperature,
            },
        }
        if system:
            params["system"] = [{"text": system}]

        started = time.monotonic()
        try:
            resp = self._client.converse(**params)
        except (ClientError, BotoCoreError) as e:
            log.warning("Bedrock converse failed: %s", e)
            raise LLMError(str(e)) from e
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
            return LLMResponse(
                text=text,
                input_tokens=in_t,
                output_tokens=out_t,
                stop_reason=str(resp.get("stopReason", "")),
                elapsed_ms=elapsed_ms,
            )
        except (KeyError, TypeError, ValueError) as e:
            log.exception("Bedrock response parse failed (elapsed=%dms)", elapsed_ms)
            raise LLMError(f"Bedrock response parse failed: {e}") from e
