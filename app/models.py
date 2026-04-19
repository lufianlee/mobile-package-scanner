from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional

from sqlalchemy import JSON, Column, Text
from sqlmodel import Field, SQLModel


class Platform(str, Enum):
    ANDROID = "android"
    IOS = "ios"


class ScanStatus(str, Enum):
    PENDING = "pending"
    EXTRACTING = "extracting"
    SCANNING = "scanning"
    LLM_FILTERING = "llm_filtering"
    COMPLETED = "completed"
    FAILED = "failed"


class Scan(SQLModel, table=True):
    """Top-level record for one uploaded APK/IPA analysis run."""

    id: Optional[int] = Field(default=None, primary_key=True)
    sha256: str = Field(index=True, unique=True, max_length=64)
    filename: str
    platform: Platform
    size_bytes: int
    status: ScanStatus = Field(default=ScanStatus.PENDING)
    error: Optional[str] = Field(default=None, sa_column=Column(Text))
    created_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None

    # App metadata, filled after parsing
    app_name: Optional[str] = None
    package_name: Optional[str] = None
    version: Optional[str] = None

    # Analysis artifacts (raw values are NEVER stored — only masked).
    manifest_findings: dict = Field(default_factory=dict, sa_column=Column(JSON))
    regex_candidates: list = Field(default_factory=list, sa_column=Column(JSON))
    entropy_candidates: list = Field(default_factory=list, sa_column=Column(JSON))
    confirmed_secrets: list = Field(default_factory=list, sa_column=Column(JSON))
    structural_findings: list = Field(default_factory=list, sa_column=Column(JSON))
    llm_summary: Optional[str] = Field(default=None, sa_column=Column(Text))
    llm_metadata: dict = Field(default_factory=dict, sa_column=Column(JSON))
