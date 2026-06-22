"""Domain management endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import get_principal
from app.db.session import get_db
from app.models.domain import (
    AuthorizedEmail,
    DomainStatus,
    DomainVerificationChallenge,
    VerifiedDomain,
)
from app.schemas import (
    AuthorizedEmailAdd,
    DomainOut,
    DomainRegisterRequest,
    DomainVerifyRequest,
)
from app.security.rbac import Principal, Role, require_roles
from app.services.domain_verification import DomainVerificationError, DomainVerificationService

router = APIRouter(prefix="/api/v1/domains", tags=["domains"])


@router.get("", response_model=list[DomainOut])
async def list_domains(
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    rows = await session.scalars(
        select(VerifiedDomain).where(
            VerifiedDomain.org_id == principal.org_id,
            VerifiedDomain.status != DomainStatus.REMOVED,
        )
    )
    return [_to_out(r) for r in rows]


@router.post("", response_model=DomainOut, status_code=status.HTTP_201_CREATED)
async def register_domain(
    payload: DomainRegisterRequest,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(require_roles(Role.ADMIN)),
):
    svc = DomainVerificationService(session)
    try:
        row, challenge = await svc.register(
            org_id=principal.org_id, domain=payload.domain, user_id=principal.user_id
        )
        await session.commit()
    except DomainVerificationError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    out = _to_out(row)
    out["challenge"] = {
        "id": challenge.id,
        "txt_record_name": challenge.txt_record_name,
        "txt_record_value": challenge.txt_record_value,
        "expires_at": challenge.expires_at.isoformat(),
    }
    return out


@router.post("/{domain_id}/verify", response_model=DomainOut)
async def verify_domain(
    domain_id: int,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    svc = DomainVerificationService(session)
    try:
        row, ok = await svc.verify(domain_id)
        await session.commit()
    except DomainVerificationError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    if not ok:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "TXT record not found or does not match. "
            "Wait for DNS propagation and retry.",
        )
    return _to_out(row)


@router.delete("/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_domain(
    domain_id: int,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(require_roles(Role.ADMIN)),
):
    svc = DomainVerificationService(session)
    try:
        await svc.remove(org_id=principal.org_id, domain_id=domain_id)
        await session.commit()
    except DomainVerificationError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e))


@router.post("/authorized-emails", status_code=status.HTTP_201_CREATED)
async def add_authorized_email(
    payload: AuthorizedEmailAdd,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(require_roles(Role.ADMIN, Role.ANALYST)),
):
    row = AuthorizedEmail(
        org_id=principal.org_id,
        email=payload.email.lower(),
        added_by_user_id=principal.user_id,
        investigation_reason=payload.investigation_reason,
    )
    session.add(row)
    try:
        await session.commit()
    except Exception:  # noqa: BLE001
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already authorized")
    return {"email": row.email, "investigation_reason": row.investigation_reason}


@router.get("/authorized-emails")
async def list_authorized_emails(
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    rows = await session.scalars(
        select(AuthorizedEmail).where(AuthorizedEmail.org_id == principal.org_id)
    )
    return [
        {"email": r.email, "investigation_reason": r.investigation_reason}
        for r in rows
    ]


def _to_out(row: VerifiedDomain) -> dict:
    return {
        "id": row.id,
        "domain": row.domain,
        "status": row.status.value,
        "added_at": row.added_at,
        "verified_at": row.verified_at,
    }
