"""API-key lifecycle service.

Single source of truth for: save / validate / replace / remove / status.

CRITICAL rules enforced here:
- The plaintext key flows ONLY from the secure input channel (HTTPS form /
  getpass) into this service's ``save_key`` / ``replace_key`` methods. It is
  immediately pushed into the secrets store and never returned again.
- The audit log records the masked + fingerprinted forms only.
- On removal, ``DehashedApiKeyRef.is_active`` is set to False and the secret
  is deleted from the store, which immediately disables all searches.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.dehashed.client import DehashedClient
from app.dehashed.exceptions import DehashedError, DehashedErrorCategory
from app.models.api_key_ref import DehashedApiKeyRef
from app.security.audit import (
    AuditEventType,
    fingerprint_key,
    record_audit,
)
from app.security.logging import get_logger
from app.security.rbac import Principal
from app.security.secrets_store import (
    DEHASHED_KEY_NAME,
    SecretNotFoundError,
    get_secrets_store,
    mask_api_key,
)


log = get_logger("services.api_keys")


class ApiKeyService:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._store = get_secrets_store()

    async def get_ref(self, org_id: str) -> Optional[DehashedApiKeyRef]:
        return await self._session.scalar(
            select(DehashedApiKeyRef).where(DehashedApiKeyRef.org_id == org_id)
        )

    async def is_configured(self, org_id: str) -> bool:
        ref = await self.get_ref(org_id)
        return bool(ref and ref.is_active and self._store.has_secret(DEHASHED_KEY_NAME))

    async def save_key(
        self, *, org_id: str, principal: Principal, key: str
    ) -> tuple[bool, str, Optional[str]]:
        """Persist a new key. Returns ``(success, masked_key, error_category)``.

        On failure no key is persisted.
        """
        if not key or len(key) < 12:
            return False, "", DehashedErrorCategory.INVALID_API_KEY.value

        # Validate by making a real authenticated request.
        client = DehashedClient(api_key=key)
        try:
            client.validate_key()
        except DehashedError as e:
            await record_audit(
                session=self._session,
                event_type=AuditEventType.API_KEY_CREATED,
                org_id=org_id,
                actor=principal,
                outcome="failure",
                api_key=key,
                error_category=e.category.value,
                detail="Validation failed during initial save",
            )
            await self._session.commit()
            return False, "", e.category.value

        # Persist to secrets store.
        self._store.put_secret(DEHASHED_KEY_NAME, key)

        # Upsert DB reference (masked + fingerprint only).
        existing = await self.get_ref(org_id)
        if existing:
            existing.masked = mask_api_key(key)
            existing.fingerprint = fingerprint_key(key)
            existing.is_active = True
            existing.last_validated_at = datetime.now(timezone.utc)
            existing.last_validation_status = "success"
            ref = existing
        else:
            ref = DehashedApiKeyRef(
                org_id=org_id,
                masked=mask_api_key(key),
                fingerprint=fingerprint_key(key),
                created_by_user_id=principal.user_id,
                last_validated_at=datetime.now(timezone.utc),
                last_validation_status="success",
                is_active=True,
            )
            self._session.add(ref)

        await record_audit(
            session=self._session,
            event_type=AuditEventType.API_KEY_CREATED,
            org_id=org_id,
            actor=principal,
            outcome="success",
            api_key=key,
            detail="API key validated and stored",
        )
        await self._session.commit()
        return True, ref.masked, None

    async def test_connection(
        self, *, org_id: str, principal: Principal
    ) -> tuple[bool, str, Optional[str]]:
        """Real connection test. Returns ``(success, masked, error_category)``."""
        ref = await self.get_ref(org_id)
        if not ref or not ref.is_active:
            return False, "", DehashedErrorCategory.INVALID_API_KEY.value
        try:
            key = self._store.get_secret(DEHASHED_KEY_NAME)
        except SecretNotFoundError:
            ref.is_active = False
            await self._session.commit()
            return False, ref.masked, DehashedErrorCategory.INVALID_API_KEY.value

        client = DehashedClient(api_key=key)
        try:
            client.validate_key()
        except DehashedError as e:
            ref.last_validation_status = e.category.value
            await record_audit(
                session=self._session,
                event_type=AuditEventType.API_KEY_TEST_CONNECTION,
                org_id=org_id,
                actor=principal,
                outcome="failure",
                api_key=key,
                error_category=e.category.value,
            )
            await self._session.commit()
            return False, ref.masked, e.category.value

        ref.last_validated_at = datetime.now(timezone.utc)
        ref.last_validation_status = "success"
        await record_audit(
            session=self._session,
            event_type=AuditEventType.API_KEY_TEST_CONNECTION,
            org_id=org_id,
            actor=principal,
            outcome="success",
            api_key=key,
        )
        await self._session.commit()
        return True, ref.masked, None

    async def replace_key(
        self, *, org_id: str, principal: Principal, new_key: str
    ) -> tuple[bool, str, Optional[str]]:
        old = await self.get_ref(org_id)
        success, masked, err = await self.save_key(
            org_id=org_id, principal=principal, key=new_key
        )
        if success and old:
            old.is_active = False
            old.replaced_by_ref_id = (await self.get_ref(org_id)).id  # the new row
            await record_audit(
                session=self._session,
                event_type=AuditEventType.API_KEY_REPLACED,
                org_id=org_id,
                actor=principal,
                outcome="success",
                api_key=new_key,
                detail="Replaced previous key",
            )
            await self._session.commit()
        elif not success:
            await record_audit(
                session=self._session,
                event_type=AuditEventType.API_KEY_REPLACED,
                org_id=org_id,
                actor=principal,
                outcome="failure",
                api_key=new_key,
                error_category=err,
            )
            await self._session.commit()
        return success, masked, err

    async def remove_key(
        self, *, org_id: str, principal: Principal
    ) -> tuple[bool, Optional[str]]:
        """Remove the key from the secrets store and mark ref inactive.
        All future DeHashed searches immediately fail closed.
        """
        ref = await self.get_ref(org_id)
        if not ref:
            return False, DehashedErrorCategory.INVALID_API_KEY.value
        try:
            self._store.delete_secret(DEHASHED_KEY_NAME)
        except Exception as e:  # noqa: BLE001
            log.error("failed_to_delete_secret", error=str(e))
        ref.is_active = False
        ref.last_validation_status = "removed"
        await record_audit(
            session=self._session,
            event_type=AuditEventType.API_KEY_REMOVED,
            org_id=org_id,
            actor=principal,
            outcome="success",
            api_key=None,
            detail="API key removed; DeHashed searches disabled",
        )
        await self._session.commit()
        return True, None

    async def status(self, org_id: str) -> dict:
        ref = await self.get_ref(org_id)
        if not ref:
            return {
                "configured": False,
                "active": False,
                "masked": None,
                "last_validated_at": None,
                "last_validation_status": None,
            }
        return {
            "configured": True,
            "active": ref.is_active and self._store.has_secret(DEHASHED_KEY_NAME),
            "masked": ref.masked,
            "last_validated_at": ref.last_validated_at.isoformat() if ref.last_validated_at else None,
            "last_validation_status": ref.last_validation_status,
        }
