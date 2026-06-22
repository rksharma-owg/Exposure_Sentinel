"""Authentication routes (login/refresh)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from jose import JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import authenticate_user, get_principal, issue_tokens
from app.config import get_settings
from app.db.session import get_db
from app.models.user import User, UserOrganization
from app.schemas import LoginRequest, TokenResponse
from app.security.rbac import Role

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    session: AsyncSession = Depends(get_db),
):
    user = await authenticate_user(session, payload.email, payload.password)
    if not user:
        # generic message — never leak whether email exists
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
    links = await session.scalars(
        select(UserOrganization).where(UserOrganization.user_id == user.id)
    )
    links_list = list(links)
    if not links_list:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No organization membership")
    # For simplicity, issue a token for the first org link. Frontend can switch.
    primary = links_list[0]
    roles = {Role(primary.role.value)}
    tokens = issue_tokens(user, primary.org_id, roles)
    user.last_login_at = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
    await session.commit()
    return tokens


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    refresh_token: str,
    session: AsyncSession = Depends(get_db),
):
    s = get_settings()
    try:
        payload = jwt.decode(refresh_token, s.jwt_secret, algorithms=[s.jwt_algorithm])
    except JWTError as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"Invalid refresh token: {e}")
    if payload.get("type") != "refresh":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong token type")
    user_id = payload["sub"]
    user = await session.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not active")
    link = await session.scalar(
        select(UserOrganization).where(UserOrganization.user_id == user_id)
    )
    if not link:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No membership")
    return issue_tokens(user, link.org_id, {Role(link.role.value)})


@router.get("/me")
async def me(principal: Principal = Depends(get_principal)):
    return {
        "user_id": principal.user_id,
        "email": principal.email,
        "org_id": principal.org_id,
        "roles": sorted(r.value for r in principal.roles),
    }
