"""Scan endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import get_principal
from app.db.session import get_db
from app.models.scan import ExposureRecord, Incident, Scan
from app.schemas import ExposureRecordOut, IncidentOut, ScanCreateRequest, ScanOut
from app.security.rbac import Principal, Role, require_roles
from app.services.api_keys import ApiKeyService
from app.services.exposure_scanner import ExposureScanner

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])


@router.post("", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def create_scan(
    payload: ScanCreateRequest,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.ANALYST)),
):
    """Kick off a new scan. Requires an active DeHashed API key + verified scope."""
    key_svc = ApiKeyService(session)
    if not await key_svc.is_configured(principal.org_id):
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "DeHashed API key not configured. Set it up in the API Keys page.",
        )
    scanner = ExposureScanner(session)
    try:
        scan = await scanner.run(
            org_id=principal.org_id,
            user_id=principal.user_id,
            investigation_reason=payload.investigation_reason,
            scope_override=payload.scope,
        )
    except RuntimeError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Scan failed: {e}")
    return _scan_out(scan)


@router.get("", response_model=list[ScanOut])
async def list_scans(
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    rows = await session.scalars(
        select(Scan)
        .where(Scan.org_id == principal.org_id)
        .order_by(Scan.started_at.desc())
        .limit(100)
    )
    return [_scan_out(r) for r in rows]


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(
    scan_id: str,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    row = await session.get(Scan, scan_id)
    if not row or row.org_id != principal.org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    return _scan_out(row)


@router.get("/{scan_id}/records", response_model=list[ExposureRecordOut])
async def get_scan_records(
    scan_id: str,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    scan = await session.get(Scan, scan_id)
    if not scan or scan.org_id != principal.org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    rows = await session.scalars(
        select(ExposureRecord)
        .where(ExposureRecord.scan_id == scan_id)
        .order_by(ExposureRecord.severity_score.desc())
    )
    return [_record_out(r) for r in rows]


@router.get("/{scan_id}/incidents", response_model=list[IncidentOut])
async def get_scan_incidents(
    scan_id: str,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    rows = await session.scalars(
        select(Incident).where(Incident.scan_id == scan_id)
    )
    return [_incident_out(r) for r in rows]


def _scan_out(row: Scan) -> dict:
    return {
        "id": row.id,
        "status": row.status.value,
        "records_found": row.records_found,
        "new_records": row.new_records,
        "started_at": row.started_at,
        "finished_at": row.finished_at,
        "error": row.error,
    }


def _record_out(row: ExposureRecord) -> dict:
    return {
        "id": row.id,
        "email": row.email,
        "username": row.username,
        "domain": row.domain,
        "source_name": row.source_name,
        "has_password": row.has_password,
        "has_password_hash": row.has_password_hash,
        "password_masked": row.password_masked,
        "severity": row.severity.value,
        "severity_score": row.severity_score,
        "is_new": row.is_new,
        "account_active": row.account_active,
        "mfa_enabled": row.mfa_enabled,
        "is_privileged": row.is_privileged,
    }


def _incident_out(row: Incident) -> dict:
    import json
    return {
        "id": row.id,
        "title": row.title,
        "summary": row.summary,
        "severity": row.severity.value,
        "recommendations": json.loads(row.recommendations or "[]"),
        "created_at": row.created_at,
    }
