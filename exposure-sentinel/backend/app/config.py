"""Application configuration.

All settings are loaded from environment variables or .env file. Secrets such as
the DeHashed API key are NEVER read from this config — they are always fetched
on demand from the configured secrets manager (see ``app.security.secrets_store``).
"""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="EXPOSURE_SENTINEL_",
        extra="ignore",
    )

    # --- App ---
    environment: Literal["development", "staging", "production"] = "production"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    fail_closed: bool = True  # production default: fail closed
    public_base_url: str = "http://localhost:8000"

    # --- Database ---
    database_url: str = Field(default="postgresql+asyncpg://sentinel:sentinel@localhost:5432/sentinel")
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # --- Redis / Celery ---
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"

    # --- Auth ---
    jwt_secret: str = Field(default="CHANGE_ME_IN_PRODUCTION")
    jwt_algorithm: str = "HS256"
    jwt_access_token_ttl_minutes: int = 30
    jwt_refresh_token_ttl_days: int = 7

    # --- Envelope encryption ---
    # Master key (KEK) — must be 32 url-safe-base64 bytes for Fernet.
    # In production, fetch from KMS. For local dev, set EXPOSURE_SENTINEL_MASTER_KEK.
    master_kek: str = Field(default="")

    # --- Secrets backend ---
    secrets_backend: Literal[
        "local_encrypted",
        "env",
        "docker_secret",
        "k8s_secret",
        "aws_sm",
        "azure_kv",
        "gcp_sm",
        "vault",
    ] = "local_encrypted"

    # Local encrypted store path (only for secrets_backend=local_encrypted)
    local_secrets_path: str = "/var/lib/exposure-sentinel/secrets.enc"

    # --- DeHashed ---
    dehashed_api_base: str = "https://api.dehashed.com"
    dehashed_timeout_seconds: float = 30.0
    dehaled_max_results_per_query: int = 1000
    dehashed_rate_limit_per_minute: int = 30
    dehashed_retention_days: int = 30

    # --- Domain verification ---
    dns_txt_challenge_prefix: str = "exposure-sentinel-verify"
    domain_verification_ttl_seconds: int = 3600

    # --- Rate limiting ---
    rate_limit_per_user_per_minute: int = 60
    rate_limit_per_org_per_minute: int = 240

    # --- Webhooks ---
    enable_dehashed_webhooks: bool = False
    webhook_secret: str = Field(default="")

    # --- Integrations (left blank = disabled) ---
    slack_webhook_url: str = ""
    teams_webhook_url: str = ""
    jira_base_url: str = ""
    jira_api_token_ref: str = ""  # secret ref, not value
    servicenow_base_url: str = ""
    servicenow_api_token_ref: str = ""
    splunk_hec_url: str = ""
    splunk_hec_token_ref: str = ""
    sentinel_workspace_id: str = ""
    sentinel_shared_key_ref: str = ""

    # --- CORS ---
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_cors(cls, v):
        if isinstance(v, str):
            return [s.strip() for s in v.split(",") if s.strip()]
        return v

    @field_validator("fail_closed", mode="before")
    @classmethod
    def _force_fail_closed_in_prod(cls, v, info):
        # If environment is production, fail_closed must always be True.
        env = info.data.get("environment", "production")
        if env == "production":
            return True
        return bool(v)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reload_settings() -> Settings:
    """Force settings reload (used by tests)."""
    get_settings.cache_clear()
    return get_settings()
