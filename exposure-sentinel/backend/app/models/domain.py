"""Domain verification models.

A domain is registered in ``VerifiedDomain`` only after the admin has proved
ownership via a DNS TXT challenge. Until verification succeeds, the row stays
in ``status='pending'`` and a ``DomainVerificationChallenge`` row holds the
random challenge token to place at ``_acme-challenge.<domain>`` (or a
configurable prefix).

Only verified domains (and explicitly allow-listed emails) can be used as
search scope.
"""
from __future__ import annotations

import enum
from datetime import datetime, timezone

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class DomainStatus(str, enum.Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"
    REMOVED = "removed"


class VerifiedDomain(Base):
    __tablename__ = "verified_domains"
    __table_args__ = (UniqueConstraint("org_id", "domain", name="uq_org_domain"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    org_id: Mapped[str] = mapped_column(String(64), index=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    status: Mapped[DomainStatus] = mapped_column(
        SAEnum(DomainStatus, name="domain_status"), default=DomainStatus.PENDING
    )
    added_by_user_id: Mapped[str] = mapped_column(String(64))
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class DomainVerificationChallenge(Base):
    __tablename__ = "domain_verification_challenges"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("verified_domains.id", ondelete="CASCADE"))
    challenge_token: Mapped[str] = mapped_column(String(128))
    txt_record_name: Mapped[str] = mapped_column(String(255))
    txt_record_value: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(default=0)


class AuthorizedEmail(Base):
    """Allow-list of individual email addresses an org is authorized to search."""
    __tablename__ = "authorized_emails"
    __table_args__ = (UniqueConstraint("org_id", "email", name="uq_org_email"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    org_id: Mapped[str] = mapped_column(String(64), index=True)
    email: Mapped[str] = mapped_column(String(255), index=True)
    added_by_user_id: Mapped[str] = mapped_column(String(64))
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    investigation_reason: Mapped[str] = mapped_column(Text)  # mandatory ticket #/reason
