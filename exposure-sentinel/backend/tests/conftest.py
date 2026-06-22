"""Pytest config & shared fixtures."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest
import pytest_asyncio

# Ensure backend/ is on the path
BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

# Force dev-mode settings before any app code imports them.
os.environ.setdefault("EXPOSURE_SENTINEL_ENVIRONMENT", "development")
os.environ.setdefault("EXPOSURE_SENTINEL_MASTER_KEK", "")  # auto-generated in dev
os.environ.setdefault("EXPOSURE_SENTINEL_SECRETS_BACKEND", "local_encrypted")
os.environ.setdefault("EXPOSURE_SENTINEL_DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("EXPOSURE_SENTINEL_REDIS_URL", "redis://localhost:6379/0")


@pytest.fixture
def tmp_secrets_path(tmp_path):
    return str(tmp_path / "secrets.enc")


@pytest_asyncio.fixture
async def memory_db():
    """In-memory SQLite async session for unit tests."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from app.db.base import Base
    import app.models  # noqa: F401  ensures all models are registered on Base.metadata

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sm = async_sessionmaker(engine, expire_on_commit=False)
    async with sm() as session:
        yield session
    await engine.dispose()
