"""LLM backend abstraction for APK/IPA Analyzer.

Three interchangeable providers:
  - bedrock:   AWS Bedrock Converse API (boto3)
  - openai:    OpenAI Chat Completions (https://api.openai.com/v1/...)
  - anthropic: Anthropic Messages API    (https://api.anthropic.com/v1/messages)

Selection via APKA_LLM_PROVIDER. Each backend implements the same
`invoke` / `invoke_json` surface consumed by the classifier + structural
analyzer so the analysis pipeline stays provider-agnostic.
"""
from app.llm.client import LLMClient, LLMError, LLMResponse, make_client

__all__ = ["LLMClient", "LLMError", "LLMResponse", "make_client"]
