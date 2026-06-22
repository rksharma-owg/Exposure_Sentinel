"""DeHashed webhook ingestion endpoint.

Only enabled when ``EXPOSURE_SENTINEL_ENABLE_DEHASHED_WEBHOOKS=true``.
Signed with HMAC-SHA256 using a shared secret stored in the secrets store
under name ``dehashed_webhook_secret``.
"""
from __future__ import annotations

import hashlib
import hmac

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.session import get_db

router = APIRouter(prefix="/api/v1/webhooks", tags=["webhooks"])


@router.post("/dehashed")
async def dehashed_webhook(
    request: Request,
    x_dehashed_signature: str | None = Header(default=None),
    session: AsyncSession = Depends(get_db),
):
    settings = get_settings()
    if not settings.enable_dehashed_webhooks:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Webhooks disabled")
    body = await request.body()
    if not x_dehashed_signature:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing signature")
    # Load shared secret from secrets store
    from app.security.secrets_store import SecretNotFoundError, get_secrets_store
    try:
        secret = get_secrets_store().get_secret("dehashed_webhook_secret")
    except SecretNotFoundError:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Webhook secret not configured")
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, x_dehashed_signature):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid signature")
    # Queue background processing
    payload = await request.json()
    from app.workers.tasks import process_webhook_payload
    process_webhook_payload.delay(payload)
    return {"accepted": True}
