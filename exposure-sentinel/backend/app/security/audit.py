"""Audit log.

Records immutable audit events for API-key lifecycle operations
(create / validate / replace / remove) WITHOUT ever storing the key value.
Only the masked representation and a SHA-256 fingerprint (truncated) are
recorded — enough to identify the same key in future events without
revealing it.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from sqlalchemy import DateTime, Enum as SAEnum, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.security.secrets_store import mask_api_key


class AuditEventType(str, Enum):
    API_KEY_CREATED = "api_key.created"
    API_KEY_VALIDATED = "api_key.validated"
    API_KEY_REPLACED = "api_key.replaced"
    API_KEY_REMOVED = "api_key.removed"
    API_KEY_TEST_CONNECTION = "api_key.test_connection"
    DOMAIN_REGISTERED = "domain.registered"
    DOMAIN_VERIFIED = "domain.verified"
    DOMAIN_REMOVED = "domain.removed"
    SCAN_STARTED = "scan.started"
    SCAN_COMPLETED = "scan.completed"
    SCAN_FAILED = "scan.failed"
    INCIDENT_CREATED = "incident.created"
    ALERT_SENT = "alert.sent"
    RBAC_DENIED = "rbac.denied"
    RATE_LIMITED = "rate.limited"


def fingerprint_key(key: str) -> str:
    """Truncated SHA-256 — enough to compare across events; not reversible."""
    h = hashlib.sha256(b"exposure-sentinel-v1:" + key.encode("utf-8")).hexdigest()
    return f"sha256:{h[:16]}"


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    event_type: Mapped[AuditEventType] = mapped_column(
        SAEnum(AuditEventType, name="audit_event_type"), index=True
    )
    org_id: Mapped[str] = mapped_column(String(64), index=True)
    actor_user_id: Mapped[str] = mapped_column(String(64))
    actor_email: Mapped[str] = mapped_column(String(255))
    actor_roles: Mapped[str] = mapped_column(String(255))

    # For API-key events only — never the key value itself.
    api_key_masked: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    api_key_fingerprint: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    # Outcome
    outcome: Mapped[str] = mapped_column(String(32))  # success | failure | denied
    error_category: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Request context
    request_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)


async def record_audit(
    *,
    session,
    event_type: AuditEventType,
    org_id: str,
    actor: "Principal",  # noqa: F821
    outcome: str,
    api_key: Optional[str] = None,
    error_category: Optional[str] = None,
    detail: Optional[str] = None,
    request_id: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> AuditEvent:
    """Create & persist an audit event. Returns the persisted row.

    ``api_key`` may be passed in (it never leaves this function as plaintext);
    only the masked + fingerprint forms are stored.
    """
    masked = mask_api_key(api_key) if api_key else None
    fp = fingerprint_key(api_key) if api_key else None
    event = AuditEvent(
        event_type=event_type,
        org_id=org_id,
        actor_user_id=actor.user_id,
        actor_email=actor.email,
        actor_roles=",".join(r.value for r in actor.roles),
        api_key_masked=masked,
        api_key_fingerprint=fp,
        outcome=outcome,
        error_category=error_category,
        detail=detail,
        request_id=request_id,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    session.add(event)
    await session.flush()
    return event
