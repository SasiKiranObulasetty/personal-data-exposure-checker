"""SQLAlchemy ORM models and Pydantic request/response schemas.

CRITICAL PRIVACY INVARIANT:
Neither AuditRecord nor AuditFinding stores raw leaked secrets, raw PII values,
or unredacted user inputs. Only masked previews, redacted excerpts, one-way SHA-256
input digests, and structural metadata are persisted.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class AuditRecord(Base):
    """Persisted sanitized summary of a privacy audit scan."""

    __tablename__ = "audit_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    input_label: Mapped[str] = mapped_column(String(120), nullable=False, default="Untitled Input")
    input_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    char_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    exposure_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    severity_tier: Mapped[str] = mapped_column(String(24), nullable=False, default="Clean")
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    redacted_preview: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    findings: Mapped[list["AuditFinding"]] = relationship(
        back_populates="audit",
        cascade="all, delete-orphan",
        order_by="AuditFinding.id",
    )


class AuditFinding(Base):
    """Persisted masked finding belonging to an AuditRecord."""

    __tablename__ = "audit_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    audit_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("audit_records.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    field_path: Mapped[str] = mapped_column(String(255), nullable=False, default="body")
    masked_value: Mapped[str] = mapped_column(String(255), nullable=False)
    redaction_tag: Mapped[str] = mapped_column(String(64), nullable=False)
    remediation_tip: Mapped[str] = mapped_column(Text, nullable=False)

    audit: Mapped["AuditRecord"] = relationship(back_populates="findings")


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------

SeverityType = Literal["Clean", "Low", "Medium", "High", "Critical"]
FindingSeverityType = Literal["Low", "Medium", "High", "Critical"]


class TextAuditRequest(BaseModel):
    """Request payload for scanning bio, resume, markdown, or raw text."""

    content: str = Field(..., min_length=1, max_length=100_000, description="User-submitted text or markdown.")
    source_type: Literal["text", "markdown", "bio", "resume"] = Field(
        default="text", description="Context label for the submitted text."
    )
    label: str = Field(default="Text Scan", min_length=1, max_length=120)
    save_history: bool = Field(default=True, description="Whether to persist sanitized findings to history.")

    @field_validator("content")
    @classmethod
    def content_must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Content must contain non-whitespace characters.")
        return value


class ProfileAuditRequest(BaseModel):
    """Request payload for scanning structured user profile JSON."""

    profile: dict[str, Any] = Field(..., description="Structured profile JSON object to audit.")
    label: str = Field(default="Profile JSON Scan", min_length=1, max_length=120)
    save_history: bool = Field(default=True, description="Whether to persist sanitized findings to history.")

    @field_validator("profile")
    @classmethod
    def profile_must_not_be_empty(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not value:
            raise ValueError("Profile JSON object must not be empty.")
        return value


class FindingOut(BaseModel):
    """Sanitized finding returned to API clients."""

    model_config = ConfigDict(from_attributes=True)

    rule_id: str
    category: str
    severity: FindingSeverityType
    field_path: str
    masked_value: str
    redaction_tag: str
    remediation_tip: str
    start_offset: int | None = None
    end_offset: int | None = None


class ChecklistItemOut(BaseModel):
    """Actionable privacy remediation checklist item."""

    id: str
    priority: Literal["P0", "P1", "P2", "P3"]
    category: str
    title: str
    action: str
    rationale: str


class AuditResponse(BaseModel):
    """Full privacy audit result including score, redacted preview, and checklist."""

    audit_id: int | None = None
    source_type: str
    input_label: str
    input_sha256: str
    char_count: int
    exposure_score: int = Field(ge=0, le=100)
    severity_tier: SeverityType
    finding_count: int = Field(ge=0)
    category_breakdown: dict[str, int]
    severity_breakdown: dict[str, int]
    redacted_text: str
    redacted_profile: dict[str, Any] | None = None
    findings: list[FindingOut]
    checklist: list[ChecklistItemOut]
    stored_in_history: bool
    created_at: datetime


class AuditHistorySummary(BaseModel):
    """Compact sanitized audit history entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    source_type: str
    input_label: str
    input_sha256: str
    char_count: int
    exposure_score: int
    severity_tier: str
    finding_count: int
    redacted_preview: str
    created_at: datetime


class AuditHistoryDetail(AuditHistorySummary):
    """Detailed sanitized audit history entry with masked findings."""

    findings: list[FindingOut]
    checklist: list[ChecklistItemOut]


class ChecklistRequest(BaseModel):
    """Optional request for generating a tailored checklist by categories."""

    categories: list[str] = Field(default_factory=list)
    severity_tier: SeverityType = "Medium"


class ChecklistResponse(BaseModel):
    """Checklist response payload."""

    severity_tier: str
    items: list[ChecklistItemOut]
