from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration sourced from environment / .env (prefix APKA_)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="APKA_",
        extra="ignore",
    )

    app_name: str = "APK / IPA Analyzer"
    data_dir: Path = Path("./data")
    db_url: str = "sqlite:///./data/apka.db"
    max_upload_mb: int = 500

    # ─── LLM backend selection ────────────────────────────────────────────
    # Provider: "bedrock" | "openai" | "anthropic"
    # Enable/disable the whole LLM stage with llm_enabled.
    llm_enabled: bool = True
    llm_provider: str = "bedrock"
    # Provider-agnostic knobs shared by every backend.
    llm_max_tokens: int = 4096
    llm_temperature: float = 0.1
    llm_timeout_seconds: int = 60
    llm_per_scan_budget_calls: int = 30
    llm_classifier_batch_size: int = 25
    llm_max_candidates_for_llm: int = 400
    llm_cache_enabled: bool = True

    # ─── Bedrock provider ────────────────────────────────────────────────
    # Authentication: when env var AWS_BEARER_TOKEN_BEDROCK is set, boto3
    # automatically uses Bedrock API key (bearer token) auth — preferred for
    # local/dev. In production, prefer IAM Role + leave the env var unset.
    # The bearer token MUST NOT be stored in this file.
    bedrock_region: str = "us-east-1"
    bedrock_model_id: str = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
    bedrock_max_retries: int = 3

    # ─── OpenAI provider ─────────────────────────────────────────────────
    # API key via APKA_OPENAI_API_KEY env var only (never commit to .env).
    # base_url is overridable for Azure / proxy / local-compatible servers.
    openai_api_key: str = ""
    openai_model: str = "gpt-4o"
    openai_base_url: str = "https://api.openai.com/v1"

    # ─── Anthropic provider ──────────────────────────────────────────────
    # API key via APKA_ANTHROPIC_API_KEY env var only.
    anthropic_api_key: str = ""
    anthropic_model: str = "claude-sonnet-4-5-20250929"
    anthropic_base_url: str = "https://api.anthropic.com"
    anthropic_api_version: str = "2023-06-01"

    # Shannon entropy threshold for L2 candidate generation. Higher = stricter.
    entropy_threshold: float = 5.0

    # Network-touching analyzers (off by default to keep scans hermetic).
    applink_verify: bool = False  # fetch /.well-known/assetlinks.json
    # Concurrent scan limit (in-process semaphore on BackgroundTasks executor).
    max_concurrent_scans: int = 2

    # ─── Backward-compatibility aliases ──────────────────────────────────
    # Existing deployments set APKA_BEDROCK_ENABLED / APKA_BEDROCK_* knobs.
    # We still read them and mirror into the provider-agnostic fields below.
    bedrock_enabled: bool | None = None
    bedrock_max_tokens: int | None = None
    bedrock_temperature: float | None = None
    bedrock_timeout_seconds: int | None = None
    bedrock_per_scan_budget_calls: int | None = None
    bedrock_classifier_batch_size: int | None = None
    bedrock_max_candidates_for_llm: int | None = None
    bedrock_cache_enabled: bool | None = None

    def model_post_init(self, __ctx) -> None:  # type: ignore[override]
        # Map legacy APKA_BEDROCK_* → provider-agnostic APKA_LLM_* when the
        # new keys were left at defaults. This lets a user with an existing
        # .env upgrade without touching anything.
        if self.bedrock_enabled is not None:
            self.llm_enabled = self.bedrock_enabled
        if self.bedrock_max_tokens is not None:
            self.llm_max_tokens = self.bedrock_max_tokens
        if self.bedrock_temperature is not None:
            self.llm_temperature = self.bedrock_temperature
        if self.bedrock_timeout_seconds is not None:
            self.llm_timeout_seconds = self.bedrock_timeout_seconds
        if self.bedrock_per_scan_budget_calls is not None:
            self.llm_per_scan_budget_calls = self.bedrock_per_scan_budget_calls
        if self.bedrock_classifier_batch_size is not None:
            self.llm_classifier_batch_size = self.bedrock_classifier_batch_size
        if self.bedrock_max_candidates_for_llm is not None:
            self.llm_max_candidates_for_llm = self.bedrock_max_candidates_for_llm
        if self.bedrock_cache_enabled is not None:
            self.llm_cache_enabled = self.bedrock_cache_enabled

    @property
    def uploads_dir(self) -> Path:
        p = self.data_dir / "uploads"
        p.mkdir(parents=True, exist_ok=True)
        return p


settings = Settings()
