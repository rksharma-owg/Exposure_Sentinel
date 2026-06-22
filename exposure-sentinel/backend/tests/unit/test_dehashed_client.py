"""Unit tests for the DeHashed client query validation & error mapping.

These use mocked HTTP responses (respx) — no real network calls. The mocked
fixtures are clearly labeled as test-only.
"""
from __future__ import annotations

import pytest
import respx
from httpx import Response

from app.dehashed.client import DehashedClient
from app.dehashed.exceptions import DehashedError, DehashedErrorCategory


@pytest.fixture(autouse=True)
def _dev_settings(monkeypatch):
    monkeypatch.setenv("EXPOSURE_SENTINEL_ENVIRONMENT", "development")
    from app.config import get_settings
    get_settings.cache_clear()
    yield


def test_validate_key_success():
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(return_value=Response(200, json={"entries": [], "balance": 100}))
        client = DehashedClient(api_key="dh_test_1234567890_abcdef")
        assert client.validate_key() is True


def test_validate_key_401():
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(return_value=Response(401, json={"error": "unauthorized"}))
        client = DehashedClient(api_key="dh_bad_key_1234567890_abc")
        with pytest.raises(DehashedError) as exc:
            client.validate_key()
        assert exc.value.category == DehashedErrorCategory.INVALID_API_KEY


def test_validate_key_402_subscription():
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(return_value=Response(402, json={"error": "out of credits"}))
        client = DehashedClient(api_key="dh_test_1234567890_abcdef")
        with pytest.raises(DehashedError) as exc:
            client.validate_key()
        assert exc.value.category == DehashedErrorCategory.SUBSCRIPTION_OR_QUOTA


def test_validate_key_429_rate_limit():
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(return_value=Response(429))
        client = DehashedClient(api_key="dh_test_1234567890_abcdef")
        with pytest.raises(DehashedError) as exc:
            client.validate_key()
        assert exc.value.category == DehashedErrorCategory.RATE_LIMIT_EXCEEDED


def test_validate_key_503_service_unavailable():
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(return_value=Response(503))
        client = DehashedClient(api_key="dh_test_1234567890_abcdef")
        with pytest.raises(DehashedError) as exc:
            client.validate_key()
        assert exc.value.category == DehashedErrorCategory.SERVICE_UNAVAILABLE


def test_search_query_validation_blocks_injection():
    client = DehashedClient(api_key="dh_test_1234567890_abcdef")
    # SQL-injection-style payloads should be rejected by the query validator.
    with pytest.raises(DehashedError) as exc:
        client.search("email:alice@example.com; DROP TABLE users; --")
    assert exc.value.category == DehashedErrorCategory.BAD_QUERY


def test_search_query_blocks_disallowed_field():
    client = DehashedClient(api_key="dh_test_1234567890_abcdef")
    with pytest.raises(DehashedError) as exc:
        client.search("credit_card:4111111111111111")
    assert exc.value.category == DehashedErrorCategory.BAD_QUERY


def test_search_returns_typed_response():
    with respx.mock(base_url="https://api.dehashed.com") as r:
        r.get("/search").mock(
            return_value=Response(
                200,
                json={
                    "entries": [
                        {
                            "id": 1,
                            "email": "alice@example.com",
                            "username": "alice",
                            "password": "hunter2",
                            "hashed_password": "$2b$abc",
                            "database_name": "AcmeBreach2023",
                        }
                    ],
                    "balance": 95,
                    "took": 142,
                },
            )
        )
        client = DehashedClient(api_key="dh_test_1234567890_abcdef")
        resp = client.search("email:alice@example.com")
        assert resp.total_results == 1
        assert resp.raw_entries[0].email == "alice@example.com"
        assert resp.raw_entries[0].database_name == "AcmeBreach2023"
        assert resp.balance == 95
