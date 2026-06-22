"""Severity scoring engine.

Severity factors (per the brief):
- credential / password-related exposure
- privileged-account status
- MFA status
- breach recency
- number of distinct Data Wells
- whether the employee account remains active

Each record gets a 0-100 score and a severity bucket.
"""
from __future__ import annotations

from datetime import datetime, timezone, timedelta
from typing import Any

from app.models.scan import Severity


def calculate_severity(record: dict[str, Any], *, data_well_count: int = 1) -> tuple[int, Severity]:
    score = 0

    # 1. Credential exposure
    has_pw = bool(record.get("password"))
    has_hash = bool(record.get("hashed_password"))
    if has_pw:
        score += 40  # plaintext password = highest priority
    if has_hash:
        score += 25
    if not has_pw and not has_hash:
        score += 5  # metadata-only exposure

    # 2. Privileged account
    if record.get("is_privileged"):
        score += 15

    # 3. MFA
    if record.get("mfa_enabled") is False:
        score += 10

    # 4. Breach recency
    breach_date = record.get("breach_date")
    if breach_date:
        if isinstance(breach_date, str):
            try:
                breach_date = datetime.fromisoformat(breach_date)
            except Exception:  # noqa: BLE001
                breach_date = None
        if breach_date:
            now = datetime.now(timezone.utc)
            if breach_date.tzinfo is None:
                breach_date = breach_date.replace(tzinfo=timezone.utc)
            days = (now - breach_date).days
            if days < 90:
                score += 15
            elif days < 365:
                score += 8
            elif days < 365 * 3:
                score += 3

    # 5. Distinct data wells
    score += min(data_well_count, 5) * 2

    # 6. Account active
    if record.get("account_active") is True:
        # Active account with leaked creds = urgent
        score += 10
    elif record.get("account_active") is False:
        score -= 5  # deactivated account is less urgent

    score = max(0, min(100, score))

    if score >= 70:
        sev = Severity.CRITICAL
    elif score >= 45:
        sev = Severity.HIGH
    elif score >= 25:
        sev = Severity.MEDIUM
    elif score >= 10:
        sev = Severity.LOW
    else:
        sev = Severity.INFO
    return score, sev


def build_recommendations(records: list[dict]) -> list[str]:
    recs: list[str] = []
    plaintext = [r for r in records if r.get("password")]
    hashes = [r for r in records if r.get("hashed_password") and not r.get("password")]
    if plaintext:
        recs.append(
            f"{len(plaintext)} records contain PLAINTEXT passwords. Force immediate password "
            "reset and review session tokens for those accounts."
        )
    if hashes:
        recs.append(
            f"{len(hashes)} records contain password hashes. Verify the hash algorithm; "
            "if weak (MD5/SHA1), force password reset."
        )
    if any(r.get("is_privileged") for r in records):
        recs.append(
            "At least one privileged account is exposed. Revoke active sessions and rotate "
            "credentials for all privileged accounts in the affected domain."
        )
    if any(r.get("mfa_enabled") is False for r in records):
        recs.append("Enforce MFA on all exposed accounts that currently lack it.")
    if any(r.get("account_active") for r in records):
        recs.append("Coordinate with HR/IAM to confirm which exposed accounts are still active.")
    if not recs:
        recs.append("No high-impact findings. Continue routine monitoring.")
    return recs
