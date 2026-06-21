"""Redaction layer between DeHashed raw responses and the LLM agent.

The agent (LLM) NEVER sees:
- complete DeHashed API keys
- plaintext passwords
- password hashes (we mask to ``hash:<first6>…``)
- full Social Security numbers / government IDs
- full credit-card numbers
- full phone numbers
- unrestricted raw responses

Sensitive fields are redacted or truncated. Email addresses, usernames and
domain names ARE preserved because they are required for the agent to reason
about exposure scope — but they must belong to the organization's verified
scope, which is enforced separately by the authorization layer.
"""
from __future__ import annotations

import re
from copy import deepcopy
from typing import Any, Iterable

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CC_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
PHONE_RE = re.compile(r"\+?\d[\d\-\(\) ]{7,}\d")

SENSITIVE_KEYS = {
    "password", "password_hash", "hashed_password", "passwd", "pwd",
    "api_key", "apikey", "secret", "token", "access_token", "refresh_token",
    "ssn", "social_security_number", "national_id",
    "credit_card", "card_number", "cc_number", "cvv",
    "phone", "phone_number", "mobile",
    "address", "street_address", "zip", "postal_code",
    "ip_address", "ip",
    "passport", "passport_number", "drivers_license",
    "dob", "date_of_birth", "birthdate",
}


def _mask_password_hash(v: str) -> str:
    if not v or len(v) < 6:
        return "hash:****"
    return f"hash:{v[:6]}…"


def _mask_value_for_key(key: str, value: Any) -> Any:
    k = key.lower()
    if k in {"password", "passwd", "pwd"}:
        return "[REDACTED:password]"
    if k in {"password_hash", "hashed_password"}:
        return _mask_password_hash(str(value)) if value else value
    if k in {"api_key", "apikey", "secret", "token", "access_token", "refresh_token"}:
        return "[REDACTED:secret]"
    if k in {"ssn", "social_security_number", "national_id"}:
        return "[REDACTED:ssn]"
    if k in {"credit_card", "card_number", "cc_number", "cvv"}:
        return "[REDACTED:card]"
    if k in {"phone", "phone_number", "mobile"}:
        s = str(value)
        return s[:3] + "***" + s[-2:] if len(s) > 5 else "[REDACTED:phone]"
    if k in {"address", "street_address"}:
        return "[REDACTED:address]"
    if k in {"zip", "postal_code"}:
        return "[REDACTED:zip]"
    if k in {"ip_address", "ip"}:
        return "[REDACTED:ip]"
    if k in {"passport", "passport_number", "drivers_license"}:
        return "[REDACTED:gov-id]"
    if k in {"dob", "date_of_birth", "birthdate"}:
        return "[REDACTED:dob]"
    return value


def redact_record(record: dict[str, Any]) -> dict[str, Any]:
    """Redact a single DeHashed record for safe display/LLM consumption."""
    out: dict[str, Any] = {}
    for k, v in record.items():
        if k.lower() in SENSITIVE_KEYS:
            out[k] = _mask_value_for_key(k, v)
        elif isinstance(v, str):
            # Apply regex scrubbing on free-text fields.
            s = v
            s = SSN_RE.sub("[REDACTED:ssn]", s)
            s = CC_RE.sub("[REDACTED:card]", s)
            s = PHONE_RE.sub("[REDACTED:phone]", s)
            out[k] = s
        elif isinstance(v, dict):
            out[k] = redact_record(v)
        elif isinstance(v, list):
            out[k] = [redact_record(i) if isinstance(i, dict) else i for i in v]
        else:
            out[k] = v
    return out


def redact_response(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [redact_record(r) for r in records]


def filter_to_authorized_scope(
    records: Iterable[dict[str, Any]],
    authorized_emails: set[str],
    authorized_domains: set[str],
) -> list[dict[str, Any]]:
    """Drop any record whose email/domain does not match the verified org scope."""
    out: list[dict[str, Any]] = []
    for r in records:
        email = (r.get("email") or "").lower()
        if email and email in authorized_emails:
            out.append(r)
            continue
        if email:
            domain = email.split("@", 1)[-1]
            if domain in authorized_domains:
                out.append(r)
                continue
        # Records without an email are kept only if their 'domain' field matches
        d = (r.get("domain") or "").lower()
        if d and d in authorized_domains:
            out.append(r)
    return out
