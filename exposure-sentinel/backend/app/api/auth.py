"""Auth dependencies: JWT issuance + principal extraction."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db.session import get_db
from app.models.user import User, UserOrganization
from app.security.rbac import Principal, Role


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


async def authenticate_user(
    session: AsyncSession, email: str, password: str
) -> Optional[User]:
    from passlib.context import CryptContext
    pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
    user = await session.scalar(select(User).where(User.email == email.lower()))
    if not user or not user.is_active:
        return None
    try:
        if not pwd.verify(password, user.password_hash):
            return None
    except Exception:  # noqa: BLE001
        return None
    return user


def issue_tokens(user: User, org_id: str, roles: set[Role]) -> dict:
    s = get_settings()
    now = datetime.now(timezone.utc)
    access_payload = {
        "sub": user.id,
        "email": user.email,
        "org_id": org_id,
        "roles": [r.value for r in roles],
        "type": "access",
        "iat": now,
        "exp": now + timedelta(minutes=s.jwt_access_token_ttl_minutes),
    }
    refresh_payload = {
        "sub": user.id,
        "type": "refresh",
        "iat": now,
        "exp": now + timedelta(days=s.jwt_refresh_token_ttl_days),
    }
    access = jwt.encode(access_payload, s.jwt_secret, algorithm=s.jwt_algorithm)
    refresh = jwt.encode(refresh_payload, s.jwt_secret, algorithm=s.jwt_algorithm)
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "expires_in": s.jwt_access_token_ttl_minutes * 60,
    }


async def get_principal(
    token: Optional[str] = Depends(oauth2_scheme),
    session: AsyncSession = Depends(get_db),
) -> Principal:
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    s = get_settings()
    try:
        payload = jwt.decode(token, s.jwt_secret, algorithms=[s.jwt_algorithm])
    except JWTError as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"Invalid token: {e}")
    if payload.get("type") != "access":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong token type")
    user_id = payload.get("sub")
    org_id = payload.get("org_id")
    roles = {Role(r) for r in payload.get("roles", []) if r in {x.value for x in Role}}
    if not user_id or not org_id or not roles:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Malformed token")
    # Ensure user still exists & is in the org
    link = await session.scalar(
        select(UserOrganization).where(
            UserOrganization.user_id == user_id,
            UserOrganization.org_id == org_id,
        )
    )
    if not link:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No membership")
    return Principal(user_id=user_id, org_id=org_id, email=payload.get("email", ""), roles=frozenset(roles))
