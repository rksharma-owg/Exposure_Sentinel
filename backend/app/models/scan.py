"""Scan & exposure-record models.

Per the security requirements, raw API responses are NOT retained long-term.
We persist only normalized, deduplicated exposure records with sensitive
fields masked. The retention policy (``Organization.retention_days``) is
enforced by a periodic Celery purge task.
"""
from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _uuid() -> str:
    return str(uuid.uuid4())


class ScanStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(String(64), index=True)
    initiated_by_user_id: Mapped[str] = mapped_column(String(64))
    scope: Mapped[str] = mapped_column(Text)  # JSON: list of domains/emails searched
    investigation_reason: Mapped[str] = mapped_column(Text)  # mandatory
    status: Mapped[ScanStatus] = mapped_column(
        SAEnum(ScanStatus, name="scan_status"), default=ScanStatus.QUEUED, index=True
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    records_found: Mapped[int] = mapped_column(Integer, default=0)
    new_records: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class ExposureRecord(Base):
    """Normalized & deduplicated exposure record.

    Sensitive fields are stored masked. The original raw row is discarded
    after normalization.
    """
    __tablename__ = "exposure_records"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(String(64), index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)

    # Identity (within org scope)
    email: Mapped[str] = mapped_column(String(255), index=True)
    username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)

    # Breach / data well metadata
    source_name: Mapped[str] = mapped_column(String(255))  # breach/collection name
    data_well_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    # Masked sensitive fields
    password_masked: Mapped[str | None] = mapped_column(String(255), nullable=True)  # hash:abcd12…
    has_password: Mapped[bool] = mapped_column(default=False)
    has_password_hash: Mapped[bool] = mapped_column(default=False)

    exposed_fields: Mapped[str] = mapped_column(Text)  # JSON list of field names exposed

    # Metadata
    breach_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    # Risk
    severity: Mapped[Severity] = mapped_column(SAEnum(Severity, name="severity"))
    severity_score: Mapped[int] = mapped_column(Integer, default=0)
    is_new: Mapped[bool] = mapped_column(default=False)  # vs previous scan

    # Account status (synced from HR/IAM — left as configurable field)
    account_active: Mapped[bool | None] = mapped_column(nullable=True)
    mfa_enabled: Mapped[bool | None] = mapped_column(nullable=True)
    is_privileged: Mapped[bool | None] = mapped_column(nullable=True)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=_uuid)
    org_id: Mapped[str] = mapped_column(String(64), index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    created_by_user_id: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(SAEnum(Severity, name="severity"))
    recommendations: Mapped[str] = mapped_column(Text)  # JSON list
    status: Mapped[str] = mapped_column(String(32), default="open")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
