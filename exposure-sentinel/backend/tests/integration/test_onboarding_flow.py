"""Integration test: full first-run onboarding flow with mocked DeHashed API.

Exercises:
- Saving a key through ApiKeyService
- Real-validation step (mocked)
- Audit event recorded without key value
- Status endpoint returns masked key
- Removal disables scans
"""
from __future__ import annotations

import pytest
import respx
from httpx import Response

from app.models.api_key_ref import DehashedApiKeyRef
from app.security.audit import AuditEvent, AuditEventType
from app.security.rbac import Principal, Role
from app.security.secrets_store import DEHASHED_KEY_NAME, get_secrets_store
from app.services.api_keys import ApiKeyService


@pytest.fixture(autouse=True)
def _dev(monkeypatch, tmp_path):
    monkeypatch.setenv("EXPOSURE_SENTINEL_ENVIRONMENT", "development")
    monkeypatch.setenv("EXPOSURE_SENTINEL_MASTER_KEK", "")
    monkeypatch.setenv("EXPOSURE_SENTINEL_SECRETS_BACKEND", "local_encrypted")
    monkeypatch.setenv("EXPOSURE_SENTINEL_LOCAL_SECRETS_PATH", str(tmp_path / "secrets.enc"))
    from app.config import get_settings
    from app.security import secrets_store, encryption
    get_settings.cache_clear()
    encryption.reset_envelope_for_tests()
    secrets_store.reset_store_for_tests()


@pytest.fixture
def principal():
    return Principal(
        user_id="admin1", org_id="org1", email="admin@example.com",
        roles=frozenset({Role.ADMIN}),
    )


@pytest.mark.asyncio
async def test_full_onboarding_success(memory_db, principal):
    svc = ApiKeyService(memory_db)

    # Initially not configured
    assert not await svc.is_configured("org1")

    # Mock the DeHashed validation endpoint
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(return_value=Response(200, json={"entries": [], "balance": 100}))
        success, masked, err = await svc.save_key(
            org_id="org1", principal=principal, key="dh_real_key_1234567890_abcdef"
        )

    assert success is True
    assert err is None
    assert masked == "dh_****cdef"
    assert await svc.is_configured("org1")

    # Audit event recorded without plaintext
    from sqlalchemy import select
    rows = (await memory_db.scalars(
        select(AuditEvent).where(AuditEvent.event_type == AuditEventType.API_KEY_CREATED)
    )).all()
    assert len(rows) == 1
    assert "dh_real_key" not in (rows[0].api_key_masked or "")
    assert "dh_real_key" not in (rows[0].api_key_fingerprint or "")
    assert rows[0].outcome == "success"

    await memory_db.commit()


@pytest.mark.asyncio
async def test_onboarding_failure_does_not_persist(memory_db, principal):
    svc = ApiKeyService(memory_db)
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(return_value=Response(401))
        success, masked, err = await svc.save_key(
            org_id="org1", principal=principal, key="dh_bad_key_1234567890"
        )
    assert success is False
    assert err == "invalid_api_key"
    assert not await svc.is_configured("org1")
    # Key MUST NOT be in the secrets store
    assert not get_secrets_store().has_secret(DEHASHED_KEY_NAME)


@pytest.mark.asyncio
async def test_remove_key_disables_scans(memory_db, principal):
    svc = ApiKeyService(memory_db)
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(return_value=Response(200, json={"entries": [], "balance": 100}))
        await svc.save_key(org_id="org1", principal=principal, key="dh_real_key_1234567890_abcdef")
        assert await svc.is_configured("org1")

        ok, _ = await svc.remove_key(org_id="org1", principal=principal)
        assert ok is True
        assert not await svc.is_configured("org1")

        # Subsequent searches should fail closed
        from app.dehashed.client import DehashedClient
        from app.dehashed.exceptions import DehashedError, DehashedErrorCategory
        with pytest.raises(DehashedError) as exc:
            DehashedClient().validate_key()
        assert exc.value.category == DehashedErrorCategory.INVALID_API_KEY
