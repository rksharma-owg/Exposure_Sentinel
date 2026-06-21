"""FastAPI application factory."""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import make_asgi_app

from app.api import agent, api_keys, domains, scans
from app.api.auth import get_principal
from app.config import get_settings
from app.security.logging import configure_logging, get_logger
from app.security.rbac import Principal


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    configure_logging()
    log = get_logger("app")
    log.info("startup", environment=get_settings().environment)
    yield
    log.info("shutdown")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Exposure Sentinel",
        description=(
            "Authorized organizational exposure-monitoring agent that integrates "
            "with the official DeHashed Search API and Data Wells API. "
            "API keys are never logged, never returned by any endpoint, and never "
            "exposed to the LLM agent."
        ),
        version="1.0.0",
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        openapi_url="/api/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ----- Routes -----
    app.include_router(api_keys.router)
    app.include_router(domains.router)
    app.include_router(scans.router)
    app.include_router(agent.router)

    # Auth routes
    from app.api.auth_routes import router as auth_router  # local import to avoid cycle
    app.include_router(auth_router)

    # MCP routes (separate process typically, but mount for convenience)
    try:
        from app.mcp.server import router as mcp_router
        app.include_router(mcp_router)
    except Exception:  # noqa: BLE001
        pass

    # Webhook ingestion
    try:
        from app.api.webhooks import router as webhook_router
        app.include_router(webhook_router)
    except Exception:  # noqa: BLE001
        pass

    # Metrics
    app.mount("/metrics", make_asgi_app())

    # ----- Global exception handlers -----
    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log = get_logger("app.errors")
        # Never leak the API key in an error response.
        from app.security.secrets_store import _registered  # type: ignore
        log.error("unhandled_exception", error=str(exc))
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )

    # ----- Health -----
    @app.get("/healthz")
    async def healthz():
        return {"status": "ok"}

    @app.get("/readyz")
    async def readyz(request: Request):
        """Fail-closed readiness check. Returns 503 if any critical
        dependency is unavailable in production."""
        s = get_settings()
        problems = []
        # Check DB
        try:
            from app.db.session import get_engine
            async with get_engine().connect() as conn:
                await conn.execute(__import__("sqlalchemy").text("SELECT 1"))
        except Exception as e:  # noqa: BLE001
            problems.append(f"database:{type(e).__name__}")
        # Check secrets store
        try:
            from app.security.secrets_store import get_secrets_store
            get_secrets_store().describe()
        except Exception as e:  # noqa: BLE001
            problems.append(f"secrets:{type(e).__name__}")
        # In production, fail closed
        if problems and s.fail_closed:
            return JSONResponse(status_code=503, content={"status": "not_ready", "problems": problems})
        return {"status": "ready", "problems": problems}

    @app.get("/")
    async def root():
        return {
            "name": "Exposure Sentinel",
            "version": "1.0.0",
            "docs": "/api/docs",
            "status": "/healthz",
        }

    return app


app = create_app()
