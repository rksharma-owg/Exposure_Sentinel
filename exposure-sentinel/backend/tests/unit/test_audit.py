"""Unit tests for the audit log."""
from __future__ import annotations

import pytest

from app.security.audit import (
    AuditEvent,
    AuditEventType,
    fingerprint_key,
    mask_api_key,
    record_audit,
)
from app.security.rbac import Principal, Role


def test_fingerprint_is_stable_and_not_reversible():
    fp1 = fingerprint_key("dh_abc1234567890")
    fp2 = fingerprint_key("dh_abc1234567890")
    fp3 = fingerprint_key("dh_different_key_9999")
    assert fp1 == fp2
    assert fp1 != fp3
    # The fingerprint must NOT contain the original key
    assert "dh_abc1234567890" not in fp1


@pytest.mark.asyncio
async def test_record_audit_persists_masked_not_plaintext(memory_db):
    principal = Principal(
        user_id="u1", org_id="org1", email="admin@example.com",
        roles=frozenset({Role.ADMIN}),
    )
    event = await record_audit(
        session=memory_db,
        event_type=AuditEventType.API_KEY_CREATED,
        org_id="org1",
        actor=principal,
        outcome="success",
        api_key="dh_supersecret_1234567890",
    )
    await memory_db.commit()
    # The masked form should be present, not the plaintext.
    assert event.api_key_masked == mask_api_key("dh_supersecret_1234567890")
    assert "dh_supersecret_1234567890" not in (event.api_key_masked or "")
    assert event.api_key_fingerprint.startswith("sha256:")
    assert "dh_supersecret_1234567890" not in (event.api_key_fingerprint or "")

    # Verify the row in DB also has no plaintext
    from sqlalchemy import select
    rows = (await memory_db.scalars(select(AuditEvent))).all()
    assert len(rows) == 1
    row = rows[0]
    assert "dh_supersecret_1234567890" not in (row.api_key_masked or "")
    assert "dh_supersecret_1234567890" not in (row.api_key_fingerprint or "")
    assert "dh_supersecret_1234567890" not in (row.detail or "")
