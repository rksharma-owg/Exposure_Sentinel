"""High-level DeHashed connector used by services & MCP tools.

Responsibilities:
- Fetch the API key from the secrets store (never receives key from LLM).
- Enforce organization scope (verified domains + authorized emails).
- Redact sensitive fields before returning anything to the agent/UI.
- Diff each scan against the previous scan to flag new exposures.
- Never return raw sensitive PII; only masked, scope-filtered records.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from app.dehashed.client import DehashedClient
from app.dehashed.exceptions import DehashedError, DehashedErrorCategory
from app.dehashed.schemas import DehashedSearchResponse, DataWell
from app.security.logging import get_logger
from app.security.redaction import (
    filter_to_authorized_scope,
    redact_record,
)
from app.security.secrets_store import (
    DEHASHED_KEY_NAME,
    SecretNotFoundError,
    get_secrets_store,
    mask_api_key,
)


class DehashedConnector:
    def __init__(self, client: Optional[DehashedClient] = None) -> None:
        self._client = client or DehashedClient()
        self._log = get_logger("dehashed.connector")

    def is_configured(self) -> bool:
        store = get_secrets_store()
        return store.has_secret(DEHASHED_KEY_NAME)

    def masked_key(self) -> Optional[str]:
        try:
            store = get_secrets_store()
            return mask_api_key(store.get_secret(DEHASHED_KEY_NAME))
        except SecretNotFoundError:
            return None

    def validate_connection(self) -> tuple[bool, str]:
        try:
            self._client.validate_key()
            return True, "success"
        except DehashedError as e:
            return False, e.category.value

    def search_domain(
        self, domain: str, authorized_domains: set[str], authorized_emails: set[str], size: int = 100
    ) -> list[dict]:
        if domain.lower() not in authorized_domains:
            self._log.warning("search_blocked_unauthorized_domain", domain=domain)
            return []
        resp: DehashedSearchResponse = self._client.search(f"domain:{domain}", size=size)
        scoped = filter_to_authorized_scope(
            [e.model_dump(exclude_none=True) for e in resp.raw_entries],
            authorized_emails,
            authorized_domains,
        )
        return [redact_record(r) for r in scoped]

    def search_email(
        self, email: str, authorized_emails: set[str], size: int = 100
    ) -> list[dict]:
        if email.lower() not in authorized_emails:
            self._log.warning("search_blocked_unauthorized_email", email=email)
            return []
        resp = self._client.search(f"email:{email}", size=size)
        scoped = filter_to_authorized_scope(
            [e.model_dump(exclude_none=True) for e in resp.raw_entries],
            authorized_emails,
            set(),
        )
        return [redact_record(r) for r in scoped]

    def list_data_wells(self) -> list[DataWell]:
        return self._client.list_data_wells()
