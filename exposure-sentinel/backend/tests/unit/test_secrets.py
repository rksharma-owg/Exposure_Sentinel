"""Unit tests for the secrets store & envelope encryption."""
from __future__ import annotations

import os

import pytest

from app.security.encryption import EnvelopeCrypto, EncryptionError, get_envelope
from app.security.secrets_store import (
    DEHASHED_KEY_NAME,
    LocalEncryptedStore,
    SecretNotFoundError,
    mask_api_key,
)


def test_mask_api_key():
    assert mask_api_key("dh_abcdef1234567890") == "dh_****7890"
    assert mask_api_key("") == ""
    assert mask_api_key("short") == "****"


def test_envelope_roundtrip():
    env = EnvelopeCrypto(kek=b"deterministic-test-kek-32-bytes-ok!!")
    ct, wdek = env.encrypt(b"super secret api key")
    assert ct != b"super secret api key"
    pt = env.decrypt(ct, wdek)
    assert pt == b"super secret api key"


def test_envelope_bad_kek_raises_in_production(monkeypatch):
    from app.config import get_settings
    monkeypatch.setenv("EXPOSURE_SENTINEL_ENVIRONMENT", "production")
    monkeypatch.setenv("EXPOSURE_SENTINEL_MASTER_KEK", "")
    # Reload settings to pick up production mode
    get_settings.cache_clear()
    with pytest.raises(EncryptionError):
        EnvelopeCrypto()
    # cleanup
    monkeypatch.setenv("EXPOSURE_SENTINEL_ENVIRONMENT", "development")
    get_settings.cache_clear()


def test_local_store_put_get_delete(tmp_path, monkeypatch):
    # Use dev env so KEK is auto-generated
    monkeypatch.setenv("EXPOSURE_SENTINEL_ENVIRONMENT", "development")
    monkeypatch.setenv("EXPOSURE_SENTINEL_MASTER_KEK", "")
    monkeypatch.setenv("EXPOSURE_SENTINEL_LOCAL_SECRETS_PATH", str(tmp_path / "secrets.enc"))

    from app.config import get_settings
    from app.security import secrets_store, encryption
    get_settings.cache_clear()
    encryption.reset_envelope_for_tests()
    secrets_store.reset_store_for_tests()

    store = LocalEncryptedStore()
    assert not store.has_secret(DEHASHED_KEY_NAME)

    store.put_secret(DEHASHED_KEY_NAME, "dh_test_key_1234567890_abc")
    assert store.has_secret(DEHASHED_KEY_NAME)
    assert store.get_secret(DEHASHED_KEY_NAME) == "dh_test_key_1234567890_abc"

    store.delete_secret(DEHASHED_KEY_NAME)
    assert not store.has_secret(DEHASHED_KEY_NAME)
    with pytest.raises(SecretNotFoundError):
        store.get_secret(DEHASHED_KEY_NAME)


def test_local_store_file_is_encrypted_at_rest(tmp_path, monkeypatch):
    monkeypatch.setenv("EXPOSURE_SENTINEL_ENVIRONMENT", "development")
    monkeypatch.setenv("EXPOSURE_SENTINEL_MASTER_KEK", "")
    monkeypatch.setenv("EXPOSURE_SENTINEL_LOCAL_SECRETS_PATH", str(tmp_path / "secrets.enc"))

    from app.config import get_settings
    from app.security import secrets_store, encryption
    get_settings.cache_clear()
    encryption.reset_envelope_for_tests()
    secrets_store.reset_store_for_tests()

    store = LocalEncryptedStore()
    secret_value = "dh_super_secret_value_xyz123"
    store.put_secret(DEHASHED_KEY_NAME, secret_value)

    raw = open(tmp_path / "secrets.enc", "rb").read()
    # The plaintext MUST NOT appear on disk
    assert secret_value.encode() not in raw
