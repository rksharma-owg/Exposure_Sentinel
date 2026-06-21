"""API-key reference model.

We NEVER store the key value here. We only store:
- ``masked``        – masked representation for display (dh_****8F2A)
- ``fingerprint``   – truncated SHA-256 for cross-event correlation
- ``last_validated_at`` – last successful real-API validation
- ``last_validation_status`` – 'success' | sanitized error category
- ``created_by_user_id``
- ``is_active``     – soft flag; when False, all DeHashed searches are blocked
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class DehashedApiKeyRef(Base):
    __tablename__ = "dehashed_api_key_refs"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    org_id: Mapped[str] = mapped_column(String(64), index=True, unique=True)
    masked: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64))
    created_by_user_id: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    last_validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_validation_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    replaced_by_ref_id: Mapped[int | None] = mapped_column(
        ForeignKey("dehashed_api_key_refs.id", ondelete="SET NULL"), nullable=True
    )
