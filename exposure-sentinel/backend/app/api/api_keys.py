"""DeHashed API-key management endpoints.

CRITICAL security notes:

- ``POST /api/v1/dehashed/api-key`` accepts the plaintext key ONLY in the
  request body. The key is immediately handed to ``ApiKeyService.save_key``,
  which pushes it into the secrets store and discards the plaintext.

- The response NEVER contains the key. It returns only the masked form.

- ``GET`` endpoints never return the key, only the masked form and metadata.

- ``DELETE`` removes the key from the secrets store immediately, which causes
  all DeHashed searches to fail closed (the connector returns 503).

- Only admins may call write endpoints; analysts/viewers may GET status.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import get_principal
from app.db.session import get_db
from app.schemas import ApiKeyInput, ApiKeyStatus, ApiKeyTestResult
from app.security.audit import AuditEventType, record_audit
from app.security.rbac import Principal, Role, require_roles
from app.services.api_keys import ApiKeyService

router = APIRouter(prefix="/api/v1/dehashed", tags=["dehashed"])


@router.get("/api-key", response_model=ApiKeyStatus)
async def get_api_key_status(
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    """Return masked metadata about the configured key (never the value)."""
    svc = ApiKeyService(session)
    return await svc.status(principal.org_id)


@router.post("/api-key", response_model=ApiKeyStatus)
async def save_api_key(
    payload: ApiKeyInput,
    request: Request,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(require_roles(Role.ADMIN)),
):
    """Initial save or re-save of the API key. The plaintext is consumed and
    discarded immediately — never returned, never logged."""
    svc = ApiKeyService(session)
    success, masked, err = await svc.save_key(
        org_id=principal.org_id, principal=principal, key=payload.key
    )
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error_category": err,
                "message": _human_error(err),
            },
        )
    # Scrub the plaintext from memory ASAP
    del payload.key
    return await svc.status(principal.org_id)


@router.post("/api-key/test", response_model=ApiKeyTestResult)
async def test_connection(
    request: Request,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    """Run a REAL authenticated request to DeHashed. Returns success only if
    the real request succeeded — never simulated."""
    svc = ApiKeyService(session)
    success, masked, err = await svc.test_connection(
        org_id=principal.org_id, principal=principal
    )
    return ApiKeyTestResult(
        success=success,
        masked=masked,
        error_category=err,
        last_validated_at=(await svc.status(principal.org_id))["last_validated_at"],
    )


@router.put("/api-key", response_model=ApiKeyStatus)
async def replace_api_key(
    payload: ApiKeyInput,
    request: Request,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(require_roles(Role.ADMIN)),
):
    svc = ApiKeyService(session)
    success, masked, err = await svc.replace_key(
        org_id=principal.org_id, principal=principal, new_key=payload.key
    )
    del payload.key
    if not success:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error_category": err, "message": _human_error(err)},
        )
    return await svc.status(principal.org_id)


@router.delete("/api-key", response_model=ApiKeyStatus)
async def remove_api_key(
    request: Request,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(require_roles(Role.ADMIN)),
):
    """Remove the key. DeHashed searches are immediately disabled (fail-closed)."""
    svc = ApiKeyService(session)
    success, err = await svc.remove_key(
        org_id=principal.org_id, principal=principal
    )
    if not success:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No API key configured")
    return await svc.status(principal.org_id)


def _human_error(category: str | None) -> str:
    from app.dehashed.exceptions import HUMAN_MESSAGES, DehashedErrorCategory
    if not category:
        return "Unknown error"
    try:
        return HUMAN_MESSAGES[DehashedErrorCategory(category)]
    except Exception:  # noqa: BLE001
        return "Unknown error"
