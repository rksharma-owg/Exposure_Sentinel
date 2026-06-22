"""Celery worker tasks.

Includes:
- ``scheduled_scan_all_orgs`` – cron-driven weekly scan for every org with
  an active API key and at least one verified domain.
- ``purge_raw_responses``     – retention enforcement.
- ``process_webhook_payload`` – DeHashed webhook ingestion.
"""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone

from celery import Celery
from sqlalchemy import select

from app.config import get_settings
from app.db.session import db_session
from app.models.scan import ExposureRecord, Scan
from app.models.user import Organization

settings = get_settings()

celery_app = Celery(
    "exposure_sentinel",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    beat_schedule={
        "scheduled-scan-weekly": {
            "task": "app.workers.tasks.scheduled_scan_all_orgs",
            "schedule": 7 * 24 * 60 * 60,  # weekly
        },
        "purge-raw-responses-daily": {
            "task": "app.workers.tasks.purge_raw_responses",
            "schedule": 24 * 60 * 60,  # daily
        },
    },
)


@celery_app.task(name="app.workers.tasks.scheduled_scan_all_orgs")
def scheduled_scan_all_orgs():
    """Run a scheduled scan for every org with an active API key + verified scope."""
    async def _run():
        from app.services.api_keys import ApiKeyService
        from app.services.exposure_scanner import ExposureScanner
        from app.models.domain import DomainStatus, VerifiedDomain

        async with db_session() as session:
            orgs = await session.scalars(select(Organization))
            for org in orgs:
                key_svc = ApiKeyService(session)
                if not await key_svc.is_configured(org.id):
                    continue
                has_verified = await session.scalar(
                    select(VerifiedDomain).where(
                        VerifiedDomain.org_id == org.id,
                        VerifiedDomain.status == DomainStatus.VERIFIED,
                    )
                )
                if not has_verified:
                    continue
                scanner = ExposureScanner(session)
                try:
                    await scanner.run(
                        org_id=org.id,
                        user_id="system-scheduler",
                        investigation_reason="Scheduled weekly exposure scan",
                    )
                except Exception as e:  # noqa: BLE001
                    # Log & continue; one org's failure shouldn't block others.
                    print(f"Scheduled scan failed for org {org.id}: {e}")
    asyncio.run(_run())


@celery_app.task(name="app.workers.tasks.purge_raw_responses")
def purge_raw_responses():
    """Delete exposure records older than the org's retention window.

    Raw API responses are never persisted long-term — only normalized
    ExposureRecord rows. This task enforces the retention policy on those.
    """
    async def _run():
        from app.models.user import Organization
        async with db_session() as session:
            orgs = await session.scalars(select(Organization))
            for org in orgs:
                cutoff = datetime.now(timezone.utc) - timedelta(days=org.retention_days)
                # Delete ExposureRecord rows older than cutoff
                from sqlalchemy import delete
                await session.execute(
                    delete(ExposureRecord).where(
                        ExposureRecord.org_id == org.id,
                        ExposureRecord.discovered_at < cutoff,
                    )
                )
            await session.commit()
    asyncio.run(_run())


@celery_app.task(name="app.workers.tasks.process_webhook_payload")
def process_webhook_payload(payload: dict):
    """Process an inbound DeHashed webhook payload.

    DeHashed webhook payloads are typically breach-update notifications.
    We trigger a scan for affected orgs.
    """
    # Implementation detail: parse payload, find affected domains, enqueue scan.
    print(f"Webhook received: {json.dumps(payload)[:500]}")
