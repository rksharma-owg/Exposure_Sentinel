"""Unit tests for the redaction layer."""
from __future__ import annotations

from app.security.redaction import filter_to_authorized_scope, redact_record


def test_redact_password_and_hash():
    r = redact_record({
        "email": "alice@example.com",
        "password": "hunter2",
        "hashed_password": "$2b$12$abcdefghijklmnopqrstuv",
        "name": "Alice Example",
    })
    assert r["password"] == "[REDACTED:password]"
    assert r["hashed_password"].startswith("hash:$2b$12")
    assert r["email"] == "alice@example.com"  # preserved


def test_redact_ssn_card_phone_in_freetext():
    r = redact_record({
        "notes": "SSN 123-45-6789 card 4111111111111111 phone +1-555-555-1212",
    })
    assert "123-45-6789" not in r["notes"]
    assert "4111111111111111" not in r["notes"]
    assert "555-555-1212" not in r["notes"]


def test_filter_to_authorized_scope_drops_outside_email():
    records = [
        {"email": "alice@example.com"},
        {"email": "bob@other.com"},
        {"email": "carol@example.com"},
        {"domain": "example.com", "ip": "1.2.3.4"},
    ]
    scoped = filter_to_authorized_scope(
        records,
        authorized_emails={"alice@example.com"},
        authorized_domains={"example.com"},
    )
    emails = [r.get("email") for r in scoped if r.get("email")]
    assert "alice@example.com" in emails
    assert "carol@example.com" in emails  # domain matches
    assert "bob@other.com" not in emails
