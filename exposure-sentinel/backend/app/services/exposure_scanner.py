"""Exposure scanner.

Coordinates:
- Load verified scope (domains + authorized emails) for the org.
- Call ``DehashedConnector`` for each scoped item.
- Normalize & deduplicate records.
- Diff against the previous successful scan to flag new exposures.
- Apply severity scoring.
- Persist ``ExposureRecord`` rows (masked sensitive fields only).
- Create an ``Incident`` summary if any CRITICAL or HIGH findings exist.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.dehashed.connector import DehashedConnector
from app.dehashed.exceptions import DehashedError
from app.models.domain import (
    AuthorizedEmail,
    DomainStatus,
    VerifiedDomain,
)
from app.models.scan import (
    ExposureRecord,
    Incident,
    Scan,
    ScanStatus,
    Severity,
)
from app.services.severity import build_recommendations, calculate_severity


def _record_fingerprint(r: dict[str, Any]) -> str:
    """Stable fingerprint for dedup."""
    key_fields = (
        r.get("email", ""),
        r.get("username", ""),
        r.get("database_name", ""),
        r.get("hashed_password") or "",
        r.get("password") or "",
    )
    return hashlib.sha1("|".join(str(x) for x in key_fields).encode("utf-8")).hexdigest()


class ExposureScanner:
    def __init__(self, session: AsyncSession, connector: DehashedConnector | None = None) -> None:
        self._session = session
        self._connector = connector or DehashedConnector()

    async def _load_scope(self, org_id: str) -> tuple[set[str], set[str]]:
        domains_q = await self._session.scalars(
            select(VerifiedDomain).where(
                VerifiedDomain.org_id == org_id,
                VerifiedDomain.status == DomainStatus.VERIFIED,
            )
        )
        emails_q = await self._session.scalars(
            select(AuthorizedEmail.email).where(AuthorizedEmail.org_id == org_id)
        )
        return (
            {d.domain.lower() for d in domains_q},
            {e.lower() for e in emails_q},
        )

    async def _previous_records(self, org_id: str) -> dict[str, str]:
        """Map fingerprint->record_id for the previous successful scan."""
        prev_scan = await self._session.scalar(
            select(Scan)
            .where(Scan.org_id == org_id, Scan.status == ScanStatus.SUCCEEDED)
            .order_by(Scan.finished_at.desc())
        )
        if not prev_scan:
            return {}
        rows = await self._session.scalars(
            select(ExposureRecord).where(ExposureRecord.scan_id == prev_scan.id)
        )
        out: dict[str, str] = {}
        for r in rows:
            fp = hashlib.sha1(
                "|".join(
                    [
                        r.email,
                        r.username or "",
                        r.source_name,
                        r.password_masked or "",
                    ]
                ).encode("utf-8")
            ).hexdigest()
            out[fp] = r.id
        return out

    async def run(
        self,
        *,
        org_id: str,
        user_id: str,
        investigation_reason: str,
        scope_override: list[str] | None = None,
    ) -> Scan:
        domains, emails = await self._load_scope(org_id)
        if scope_override:
            # restrict to verified scope
            domains = {d for d in scope_override if d.lower() in domains}
            emails = {e for e in scope_override if e.lower() in emails}
        if not domains and not emails:
            raise RuntimeError("No verified domains or authorized emails in scope.")

        scan = Scan(
            org_id=org_id,
            initiated_by_user_id=user_id,
            scope=json.dumps({"domains": sorted(domains), "emails": sorted(emails)}),
            investigation_reason=investigation_reason,
            status=ScanStatus.RUNNING,
        )
        self._session.add(scan)
        await self._session.flush()

        previous = await self._previous_records(org_id)
        seen_fps: set[str] = set()
        all_records: list[dict[str, Any]] = []

        try:
            for d in domains:
                records = self._connector.search_domain(d, domains, emails)
                all_records.extend(records)
            for e in emails:
                records = self._connector.search_email(e, emails)
                all_records.extend(records)

            # Dedup
            unique: list[dict[str, Any]] = []
            for r in all_records:
                fp = _record_fingerprint(r)
                if fp in seen_fps:
                    continue
                seen_fps.add(fp)
                unique.append(r)

            # Group by email to compute data_well_count per user
            by_email: dict[str, list[dict[str, Any]]] = {}
            for r in unique:
                by_email.setdefault(r.get("email", "").lower(), []).append(r)

            new_count = 0
            for r in unique:
                fp = _record_fingerprint(r)
                is_new = fp not in previous
                if is_new:
                    new_count += 1
                dw_count = len({(x.get("database_name") or "") for x in by_email.get(r.get("email", "").lower(), [])})
                score, sev = calculate_severity(r, data_well_count=dw_count)
                rec = ExposureRecord(
                    org_id=org_id,
                    scan_id=scan.id,
                    email=r.get("email", "") or "",
                    username=r.get("username"),
                    domain=r.get("domain") or (r.get("email", "") or "").split("@", 1)[-1] or None,
                    source_name=r.get("database_name") or "unknown",
                    data_well_id=r.get("data_well_id"),
                    password_masked=r.get("hashed_password") or None,  # already masked upstream
                    has_password=bool(r.get("password")),
                    has_password_hash=bool(r.get("hashed_password")),
                    exposed_fields=json.dumps(sorted(r.keys())),
                    breach_date=None,
                    severity=sev,
                    severity_score=score,
                    is_new=is_new,
                    account_active=r.get("account_active"),
                    mfa_enabled=r.get("mfa_enabled"),
                    is_privileged=r.get("is_privileged"),
                )
                self._session.add(rec)

            scan.records_found = len(unique)
            scan.new_records = new_count
            scan.status = ScanStatus.SUCCEEDED
            scan.finished_at = datetime.now(timezone.utc)

            # Auto-create incident for CRITICAL/HIGH findings
            if any(calculate_severity(r)[1] in (Severity.CRITICAL, Severity.HIGH) for r in unique):
                incident = Incident(
                    org_id=org_id,
                    scan_id=scan.id,
                    created_by_user_id=user_id,
                    title=f"Exposure scan {scan.id[:8]} — high-severity findings",
                    summary=(
                        f"Scan completed with {len(unique)} unique records "
                        f"({new_count} new). See dashboard for details."
                    ),
                    severity=Severity.HIGH,
                    recommendations=json.dumps(build_recommendations(unique)),
                )
                self._session.add(incident)

            await self._session.commit()
            return scan

        except DehashedError as e:
            scan.status = ScanStatus.FAILED
            scan.error = e.category.value
            scan.finished_at = datetime.now(timezone.utc)
            await self._session.commit()
            raise
        except Exception as e:  # noqa: BLE001
            scan.status = ScanStatus.FAILED
            scan.error = str(e)[:500]
            scan.finished_at = datetime.now(timezone.utc)
            await self._session.commit()
            raise
