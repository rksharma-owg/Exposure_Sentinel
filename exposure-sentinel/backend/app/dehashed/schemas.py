"""Pydantic schemas for DeHashed API responses.

These reflect the public DeHashed Search API response shape. We avoid
inventing fields — anything DeHashed returns that we don't model is preserved
verbatim under ``extras`` for normalization but is later redacted.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field


class DehashedEntry(BaseModel):
    id: Optional[int] = None
    email: Optional[str] = None
    ip: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    hashed_password: Optional[str] = None
    database_name: Optional[str] = None  # = "Data Well" / breach name
    name: Optional[Optional[str]] = None
    dob: Optional[str] = None
    address: Optional[str] = None
    phone: Optional[str] = None
    vin: Optional[str] = None
    ssnn_hash: Optional[str] = None
    extras: dict[str, Any] = Field(default_factory=dict)

    model_config = {"extra": "allow"}


class DehashedSearchResponse(BaseModel):
    raw_entries: list[DehashedEntry]
    total_results: int
    request_id: Optional[str] = None
    took_ms: int
    balance: Optional[int] = None  # remaining credits


class DataWell(BaseModel):
    id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    date: Optional[datetime] = None
    records_count: Optional[int] = None
    extras: dict[str, Any] = Field(default_factory=dict)
