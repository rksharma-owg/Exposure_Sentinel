"""Standalone backend for CLI mode.

Bootstraps an in-process SQLite database, an async session, a default org +
admin user, and the secrets store — all without requiring Postgres/Redis.

This lets the CLI run as a true standalone tool on a laptop or jump host.
"""
from __future__ import annotations

import asyncio
import os
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Optional

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.cli_config import APP_DIR, DB_PATH, SECRETS_PATH, CliConfig
from app.db.base import Base
import app.models  # noqa: F401  registers all models


_engine: Optional[AsyncEngine] = None
_sessionmaker: Optional[async_sessionmaker[AsyncSession]] = None
_bootstrapped = False


def _ensure_env() -> None:
    """Set environment variables so the rest of the app uses our local paths."""
    os.environ.setdefault("EXPOSURE_SENTINEL_ENVIRONMENT", "development")
    os.environ.setdefault(
        "EXPOSURE_SENTINEL_DATABASE_URL",
        f"sqlite+aiosqlite:///{DB_PATH}",
    )
    os.environ.setdefault("EXPOSURE_SENTINEL_REDIS_URL", "redis://localhost:6379/0")
    os.environ.setdefault("EXPOSURE_SENTINEL_SECRETS_BACKEND", "local_encrypted")
    os.environ.setdefault(
        "EXPOSURE_SENTINEL_LOCAL_SECRETS_PATH",
        str(SECRETS_PATH),
    )
    os.environ.setdefault("EXPOSURE_SENTINEL_MASTER_KEK", "")  # auto in dev
    os.environ.setdefault("EXPOSURE_SENTINEL_JWT_SECRET", "cli-dev-jwt-secret")
    os.environ.setdefault("EXPOSURE_SENTINEL_FAIL_CLOSED", "false")
    # Reload settings cache so our env vars take effect.
    from app.config import get_settings
    get_settings.cache_clear()
    # Reset cached singletons
    from app.security import encryption, secrets_store
    encryption.reset_envelope_for_tests()
    secrets_store.reset_store_for_tests()


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        _ensure_env()
        # Ensure parent dir exists for SQLite file
        APP_DIR.mkdir(parents=True, exist_ok=True)
        _engine = create_async_engine(
            f"sqlite+aiosqlite:///{DB_PATH}",
            echo=False,
        )
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    global _sessionmaker
    if _sessionmaker is None:
        _sessionmaker = async_sessionmaker(get_engine(), expire_on_commit=False)
    return _sessionmaker


async def ensure_schema() -> None:
    eng = get_engine()
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def ensure_bootstrap() -> tuple[str, str, str]:
    """Ensure the default org + admin user exist. Returns (org_id, user_id, email)."""
    global _bootstrapped
    if _bootstrapped:
        # Return cached values
        return ("default", "cli-admin", "admin@local.sentinel")
    await ensure_schema()
    from app.models.user import Organization, User, UserOrganization
    from app.security.rbac import Role
    import bcrypt
    from sqlalchemy import select

    def _hash(p: str) -> str:
        # bcrypt directly — avoids passlib's wrap-bug detection issue
        return bcrypt.hashpw(p.encode()[:72], bcrypt.gensalt()).decode("ascii")

    sm = get_sessionmaker()
    async with sm() as session:
        org = await session.get(Organization, "default")
        if not org:
            org = Organization(id="default", name="Default Organization")
            session.add(org)
            await session.flush()
        user = await session.get(User, "cli-admin")
        if not user:
            user = User(
                id="cli-admin",
                email="admin@local.sentinel",
                password_hash=_hash("changeme-local-only"),
                full_name="CLI Admin",
                is_active=True,
                is_superadmin=True,
            )
            session.add(user)
            await session.flush()
        link = await session.scalar(
            select(UserOrganization).where(
                UserOrganization.user_id == user.id,
                UserOrganization.org_id == org.id,
            )
        )
        if not link:
            session.add(UserOrganization(user_id=user.id, org_id=org.id, role=Role.ADMIN))
        await session.commit()
    _bootstrapped = True
    return ("default", "cli-admin", "admin@local.sentinel")


@asynccontextmanager
async def standalone_session() -> AsyncIterator[AsyncSession]:
    await ensure_bootstrap()
    sm = get_sessionmaker()
    async with sm() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


def make_principal():
    from app.security.rbac import Principal, Role
    return Principal(
        user_id="cli-admin",
        org_id="default",
        email="admin@local.sentinel",
        roles=frozenset({Role.ADMIN}),
    )


def reset_for_tests() -> None:
    global _engine, _sessionmaker, _bootstrapped
    _engine = None
    _sessionmaker = None
    _bootstrapped = False
