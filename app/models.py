from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from sqlalchemy import JSON, Column, Text
from sqlmodel import Field, SQLModel


class Platform(str, Enum):
    ANDROID = "android"
    IOS = "ios"
    WINDOWS = "windows"
    SOURCE = "source"


class ScanStatus(str, Enum):
    PENDING = "pending"
    EXTRACTING = "extracting"
    SCANNING = "scanning"
    LLM_FILTERING = "llm_filtering"
    COMPLETED = "completed"
    FAILED = "failed"


class LLMMode(str, Enum):
    """How aggressively the LLM stage runs against the candidate set.

    - PARTIAL: regex candidates first, entropy as filler, capped at
      settings.llm_max_candidates_for_llm. Bounded cost / time.
    - FULL: every candidate is classified, call budget is raised to cover
      the full set. Higher cost / latency, potentially more findings.
    """

    PARTIAL = "partial"
    FULL = "full"


class Scan(SQLModel, table=True):
    """Top-level record for one uploaded APK/IPA analysis run."""

    id: Optional[int] = Field(default=None, primary_key=True)
    sha256: str = Field(index=True, unique=True, max_length=64)
    filename: str
    platform: Platform
    size_bytes: int
    status: ScanStatus = Field(default=ScanStatus.PENDING)
    llm_mode: LLMMode = Field(default=LLMMode.PARTIAL)
    error: Optional[str] = Field(default=None, sa_column=Column(Text))
    created_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None

    app_name: Optional[str] = None
    package_name: Optional[str] = None
    version: Optional[str] = None

    # ----- Pipeline artifacts -----
    manifest_findings: dict = Field(default_factory=dict, sa_column=Column(JSON))
    manifest_security: list = Field(default_factory=list, sa_column=Column(JSON))
    permissions: list = Field(default_factory=list, sa_column=Column(JSON))
    network_security_config: dict = Field(default_factory=dict, sa_column=Column(JSON))
    deep_links: list = Field(default_factory=list, sa_column=Column(JSON))
    libraries: dict = Field(default_factory=dict, sa_column=Column(JSON))
    certificates: dict = Field(default_factory=dict, sa_column=Column(JSON))
    trackers: list = Field(default_factory=list, sa_column=Column(JSON))
    sensitive_apis: list = Field(default_factory=list, sa_column=Column(JSON))
    hardcoded_files: dict = Field(default_factory=dict, sa_column=Column(JSON))
    network_indicators: dict = Field(default_factory=dict, sa_column=Column(JSON))
    code_sast: dict = Field(default_factory=dict, sa_column=Column(JSON))
    binary_security: dict = Field(default_factory=dict, sa_column=Column(JSON))
    ats_analysis: dict = Field(default_factory=dict, sa_column=Column(JSON))

    # Phase 3 additions
    strings_resources: dict = Field(default_factory=dict, sa_column=Column(JSON))
    perm_code_map: dict = Field(default_factory=dict, sa_column=Column(JSON))
    dependencies: dict = Field(default_factory=dict, sa_column=Column(JSON))
    applink_results: list = Field(default_factory=list, sa_column=Column(JSON))
    provisioning_profiles: list = Field(default_factory=list, sa_column=Column(JSON))
    appx_info: dict = Field(default_factory=dict, sa_column=Column(JSON))
    source_archive: dict = Field(default_factory=dict, sa_column=Column(JSON))
    risk_dashboard: dict = Field(default_factory=dict, sa_column=Column(JSON))

    # Phase 4 additions (resolver-aware deep manifest analysis)
    backup_rules: dict = Field(default_factory=dict, sa_column=Column(JSON))
    file_provider: dict = Field(default_factory=dict, sa_column=Column(JSON))
    manifest_metadata: dict = Field(default_factory=dict, sa_column=Column(JSON))
    resolved_metadata_secrets: list = Field(default_factory=list, sa_column=Column(JSON))

    # Phase 5: consolidated attack-surface model (exported entry points,
    # reachability/attacker classification, exposure score).
    attack_surface: dict = Field(default_factory=dict, sa_column=Column(JSON))

    # Secrets / LLM stage
    regex_candidates: list = Field(default_factory=list, sa_column=Column(JSON))
    entropy_candidates: list = Field(default_factory=list, sa_column=Column(JSON))
    confirmed_secrets: list = Field(default_factory=list, sa_column=Column(JSON))
    structural_findings: list = Field(default_factory=list, sa_column=Column(JSON))
    llm_summary: Optional[str] = Field(default=None, sa_column=Column(Text))
    llm_metadata: dict = Field(default_factory=dict, sa_column=Column(JSON))
