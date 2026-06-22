"""Unit tests for the severity engine."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.models.scan import Severity
from app.services.severity import build_recommendations, calculate_severity


def test_plaintext_password_is_critical():
    record = {
        "email": "alice@example.com",
        "password": "hunter2",
        "breach_date": (datetime.now(timezone.utc) - timedelta(days=10)).isoformat(),
        "is_privileged": True,
        "mfa_enabled": False,
        "account_active": True,
    }
    score, sev = calculate_severity(record, data_well_count=3)
    assert sev == Severity.CRITICAL
    assert score >= 70


def test_metadata_only_is_low_or_info():
    record = {"email": "alice@example.com"}
    score, sev = calculate_severity(record, data_well_count=1)
    assert sev in (Severity.LOW, Severity.INFO)


def test_recommendations_mention_plaintext():
    recs = build_recommendations([
        {"email": "alice@example.com", "password": "x"},
        {"email": "bob@example.com", "hashed_password": "$2b$abc"},
    ])
    text = " ".join(recs).lower()
    assert "plaintext" in text
    assert "hash" in text
