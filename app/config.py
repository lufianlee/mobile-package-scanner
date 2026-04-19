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

    # Bedrock
    # Authentication: when env var AWS_BEARER_TOKEN_BEDROCK is set, boto3
    # automatically uses Bedrock API key (bearer token) auth — preferred for
    # local/dev. In production, prefer IAM Role + leave the env var unset.
    # The bearer token MUST NOT be stored in this file.
    bedrock_enabled: bool = True
    bedrock_region: str = "us-east-1"
    # Update to the latest Sonnet inference profile available in your region.
    # Example IDs: "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
    #              "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
    bedrock_model_id: str = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
    bedrock_max_tokens: int = 4096
    bedrock_temperature: float = 0.1
    bedrock_timeout_seconds: int = 60
    bedrock_max_retries: int = 3
    # Hard cap on Bedrock calls per scan to bound cost.
    bedrock_per_scan_budget_calls: int = 30
    # How many candidates we send to the LLM per call.
    bedrock_classifier_batch_size: int = 25
    # Hard cap on candidates handed to the LLM per scan. Regex hits are kept
    # whole; entropy hits fill the remainder. Without this, an APK with thousands
    # of high-entropy strings would saturate the call budget instantly.
    bedrock_max_candidates_for_llm: int = 400
    # Shannon entropy threshold for L2 candidate generation. Higher = stricter.
    entropy_threshold: float = 5.0

    # Network-touching analyzers (off by default to keep scans hermetic).
    applink_verify: bool = False  # fetch /.well-known/assetlinks.json
    # Concurrent scan limit (in-process semaphore on BackgroundTasks executor).
    max_concurrent_scans: int = 2
    # Bedrock response cache (file-based under data/bedrock_cache/).
    bedrock_cache_enabled: bool = True

    @property
    def uploads_dir(self) -> Path:
        p = self.data_dir / "uploads"
        p.mkdir(parents=True, exist_ok=True)
        return p


settings = Settings()
