"""Envelope-encryption utilities.

We never store the DeHashed API key directly. Instead, when an admin saves a
key through the secure onboarding flow, the key is:
1. Wrapped with a Data Encryption Key (DEK).
2. The DEK is wrapped with the Master Encryption Key (KEK) — which itself
   lives in a real KMS in production (AWS KMS / Azure KV / GCP KMS / Vault
   Transit). Locally we use a Fernet key supplied via env var.
3. Only the wrapped DEK + wrapped value are persisted to disk (in the local
   encrypted store path), never to PostgreSQL.
"""
from __future__ import annotations

import base64
import os
import secrets as py_secrets
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

from app.config import get_settings


class EncryptionError(Exception):
    """Raised when envelope encryption/decryption fails."""


def _load_or_create_kek() -> bytes:
    """Return the raw KEK. In production this comes from KMS — we never
    generate a random KEK in production; we require it to be supplied.
    """
    settings = get_settings()
    kek = settings.master_kek
    if not kek:
        if settings.environment == "production":
            raise EncryptionError(
                "Master KEK must be supplied via EXPOSURE_SENTINEL_MASTER_KEK in production. "
                "Refusing to generate a random KEK."
            )
        # dev only
        return Fernet.generate_key()
    # accept either url-safe base64 Fernet key or hex
    try:
        return base64.urlsafe_b64decode(kek.encode() if isinstance(kek, str) else kek)
    except Exception as exc:  # noqa: BLE001
        raise EncryptionError(f"Invalid KEK encoding: {exc}") from exc


class EnvelopeCrypto:
    """Envelope encryption using Fernet (AES-128-CBC + HMAC-SHA256)."""

    def __init__(self, kek: Optional[bytes] = None) -> None:
        self._kek = kek or _load_or_create_kek()
        try:
            self._fernet = Fernet(self._kek if isinstance(self._kek, bytes) and len(self._kek) == 44 else Fernet.generate_key() if not self._kek else self._kek)
        except Exception:
            # If KEK is raw bytes (not a Fernet key), derive a Fernet key from it.
            from hashlib import sha256
            derived = base64.urlsafe_b64encode(sha256(self._kek).digest())
            self._fernet = Fernet(derived)

    def generate_dek(self) -> bytes:
        return Fernet.generate_key()

    def wrap_dek(self, dek: bytes) -> bytes:
        return self._fernet.encrypt(dek)

    def unwrap_dek(self, wrapped_dek: bytes) -> bytes:
        try:
            return self._fernet.decrypt(wrapped_dek)
        except InvalidToken as exc:
            raise EncryptionError("Failed to unwrap DEK — KEK mismatch?") from exc

    def encrypt(self, plaintext: bytes, dek: Optional[bytes] = None) -> tuple[bytes, bytes]:
        """Encrypt ``plaintext`` with a freshly generated DEK.
        Returns ``(ciphertext, wrapped_dek)``.
        """
        dek = dek or self.generate_dek()
        f = Fernet(dek)
        ct = f.encrypt(plaintext)
        return ct, self.wrap_dek(dek)

    def decrypt(self, ciphertext: bytes, wrapped_dek: bytes) -> bytes:
        dek = self.unwrap_dek(wrapped_dek)
        f = Fernet(dek)
        try:
            return f.decrypt(ciphertext)
        except InvalidToken as exc:
            raise EncryptionError("Failed to decrypt ciphertext with unwrapped DEK") from exc


_envelope: EnvelopeCrypto | None = None


def get_envelope() -> EnvelopeCrypto:
    global _envelope
    if _envelope is None:
        _envelope = EnvelopeCrypto()
    return _envelope


def reset_envelope_for_tests() -> None:
    global _envelope
    _envelope = None
