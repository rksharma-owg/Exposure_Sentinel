"""Pydantic v2 API schemas (request/response models)."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, EmailStr, Field


# ----------------------------------------------------------------- auth
class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


# ----------------------------------------------------------------- api keys
class ApiKeyInput(BaseModel):
    """NEVER returned by any endpoint. Used only to receive a key from the
    secure form / masked CLI."""
    key: str = Field(..., min_length=12, max_length=512)


class ApiKeyStatus(BaseModel):
    configured: bool
    active: bool
    masked: Optional[str] = None
    last_validated_at: Optional[str] = None
    last_validation_status: Optional[str] = None


class ApiKeyTestResult(BaseModel):
    success: bool
    masked: Optional[str] = None
    error_category: Optional[str] = None
    last_validated_at: Optional[str] = None


# ----------------------------------------------------------------- domains
class DomainRegisterRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)


class DomainVerifyRequest(BaseModel):
    challenge_id: int


class AuthorizedEmailAdd(BaseModel):
    email: EmailStr
    investigation_reason: str = Field(..., min_length=3, max_length=500)


class DomainOut(BaseModel):
    id: int
    domain: str
    status: str
    added_at: datetime
    verified_at: Optional[datetime] = None
    challenge: Optional[dict[str, Any]] = None


# ----------------------------------------------------------------- scans
class ScanCreateRequest(BaseModel):
    investigation_reason: str = Field(..., min_length=3, max_length=500)
    scope: Optional[list[str]] = None  # restrict to verified scope


class ScanOut(BaseModel):
    id: str
    status: str
    records_found: int
    new_records: int
    started_at: datetime
    finished_at: Optional[datetime] = None
    error: Optional[str] = None


class ExposureRecordOut(BaseModel):
    id: str
    email: str
    username: Optional[str] = None
    domain: Optional[str] = None
    source_name: str
    has_password: bool
    has_password_hash: bool
    password_masked: Optional[str] = None
    severity: str
    severity_score: int
    is_new: bool
    account_active: Optional[bool] = None
    mfa_enabled: Optional[bool] = None
    is_privileged: Optional[bool] = None


class IncidentOut(BaseModel):
    id: str
    title: str
    summary: str
    severity: str
    recommendations: list[str]
    created_at: datetime


# ----------------------------------------------------------------- agent
class AgentMessage(BaseModel):
    """A single chat message from the user to the Exposure Sentinel agent."""
    message: str
    org_id: Optional[str] = None  # falls back to principal's org


class AgentReply(BaseModel):
    reply: str
    actions: list[dict[str, Any]] = Field(default_factory=list)
    requires_input: bool = False
    input_type: Optional[str] = None  # "api_key" | "domain" | "none"
