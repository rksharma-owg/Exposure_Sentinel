"""DNS TXT challenge-based domain ownership verification.

Flow:
1. Admin registers ``example.com``.
2. We create a ``DomainVerificationChallenge`` with a random token and
   compute the TXT record name ``exposure-sentinel-verify.<domain>``.
3. The admin publishes the TXT record.
4. We resolve the TXT record via dnspython; if it matches the token, we flip
   the domain to ``verified``.
"""
from __future__ import annotations

import secrets as py_secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import dns.resolver
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models.domain import (
    DomainStatus,
    DomainVerificationChallenge,
    VerifiedDomain,
)


class DomainVerificationError(Exception):
    pass


class DomainVerificationService:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session
        self._settings = get_settings()

    async def register(
        self, *, org_id: str, domain: str, user_id: str
    ) -> tuple[VerifiedDomain, DomainVerificationChallenge]:
        domain = domain.lower().strip()
        existing = await self._session.scalar(
            select(VerifiedDomain).where(
                VerifiedDomain.org_id == org_id,
                VerifiedDomain.domain == domain,
            )
        )
        if existing and existing.status != DomainStatus.REMOVED:
            raise DomainVerificationError(f"{domain} already registered")
        row = VerifiedDomain(
            org_id=org_id,
            domain=domain,
            status=DomainStatus.PENDING,
            added_by_user_id=user_id,
        )
        self._session.add(row)
        await self._session.flush()
        challenge = self._new_challenge(row.id, domain)
        self._session.add(challenge)
        await self._session.flush()
        return row, challenge

    def _new_challenge(self, domain_id: int, domain: str) -> DomainVerificationChallenge:
        token = py_secrets.token_urlsafe(32)
        prefix = self._settings.dns_txt_challenge_prefix
        return DomainVerificationChallenge(
            domain_id=domain_id,
            challenge_token=token,
            txt_record_name=f"{prefix}.{domain}",
            txt_record_value=f"exposure-sentinel-verify={token}",
            expires_at=datetime.now(timezone.utc)
            + timedelta(seconds=self._settings.domain_verification_ttl_seconds),
        )

    async def verify(self, challenge_id: int) -> tuple[VerifiedDomain, bool]:
        challenge = await self._session.get(DomainVerificationChallenge, challenge_id)
        if not challenge:
            raise DomainVerificationError("Challenge not found")
        if challenge.expires_at < datetime.now(timezone.utc):
            raise DomainVerificationError("Challenge expired")
        challenge.attempts += 1
        domain_row = await self._session.get(VerifiedDomain, challenge.domain_id)
        if not domain_row:
            raise DomainVerificationError("Domain not found")

        ok = self._check_txt(challenge.txt_record_name, challenge.txt_record_value)
        if ok:
            domain_row.status = DomainStatus.VERIFIED
            domain_row.verified_at = datetime.now(timezone.utc)
        else:
            domain_row.status = DomainStatus.FAILED
        await self._session.flush()
        return domain_row, ok

    def _check_txt(self, name: str, expected: str) -> bool:
        try:
            answers = dns.resolver.resolve(name, "TXT", lifetime=10)
        except Exception:  # noqa: BLE001
            return False
        for rdata in answers:
            for txt in rdata.strings:
                if isinstance(txt, bytes):
                    txt = txt.decode("utf-8", errors="ignore")
                if txt.strip() == expected.strip():
                    return True
        return False

    async def remove(self, *, org_id: str, domain_id: int) -> None:
        row = await self._session.get(VerifiedDomain, domain_id)
        if not row or row.org_id != org_id:
            raise DomainVerificationError("Domain not found")
        row.status = DomainStatus.REMOVED
        await self._session.flush()
