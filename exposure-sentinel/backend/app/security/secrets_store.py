"""Pluggable secrets store.

The secrets store is the ONLY component that holds the DeHashed API key in
encrypted form. All other components ask the store for the key by name and
receive the plaintext value in memory — they must never persist it.

Supported backends (selected via ``settings.secrets_backend``):

- ``local_encrypted``  – on-disk Fernet-encrypted JSON file (dev / small deploys)
- ``env``              – environment variable ``DEHASHED_API_KEY`` (dev only)
- ``docker_secret``    – read from ``/run/secrets/dehashed_api_key``
- ``k8s_secret``       – mounted file at ``/etc/secrets/dehashed_api_key``
- ``aws_sm``           – AWS Secrets Manager (boto3)
- ``azure_kv``         – Azure Key Vault
- ``gcp_sm``           – Google Secret Manager
- ``vault``            – HashiCorp Vault KV v2

Every backend implements the ``SecretsStore`` Protocol. The store is also
responsible for NEVER logging the secret value (the structured-log filter
``SecretScrubberFilter`` enforces a defense-in-depth belt).
"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Any, Optional, Protocol, runtime_checkable

from app.config import get_settings
from app.security.encryption import EncryptionError, get_envelope


DEHASHED_KEY_NAME = "dehashed_api_key"


class SecretNotFoundError(Exception):
    """Raised when a secret is requested but not present."""


class SecretStoreError(Exception):
    """Raised when the store itself is unavailable / fails."""


@runtime_checkable
class SecretsStore(Protocol):
    def get_secret(self, name: str) -> str: ...
    def put_secret(self, name: str, value: str) -> None: ...
    def delete_secret(self, name: str) -> None: ...
    def has_secret(self, name: str) -> bool: ...
    def describe(self) -> dict[str, Any]:
        """Return non-sensitive metadata for audit/UI (backend name, no values)."""
        ...


# ---------------------------------------------------------------------------
# Local encrypted store
# ---------------------------------------------------------------------------


class LocalEncryptedStore:
    """File-backed Fernet envelope-encrypted JSON of secrets.

    File format (on disk, all base64):
    {
      "version": 1,
      "secrets": {
        "dehashed_api_key": {"ciphertext": "...", "wrapped_dek": "..."}
      }
    }
    """

    def __init__(self, path: Optional[str] = None) -> None:
        settings = get_settings()
        self.path = Path(path or settings.local_secrets_path)
        self._lock = threading.Lock()
        self._envelope = get_envelope()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "secrets": {}}
        try:
            raw = self.path.read_bytes()
            return json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            raise SecretStoreError(f"Corrupt local secrets file: {exc}") from exc

    def _save(self, data: dict[str, Any]) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_bytes(json.dumps(data).encode("utf-8"))
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def get_secret(self, name: str) -> str:
        with self._lock:
            data = self._load()
            entry = data.get("secrets", {}).get(name)
            if not entry:
                raise SecretNotFoundError(name)
            try:
                pt = self._envelope.decrypt(
                    base64_decode(entry["ciphertext"]),
                    base64_decode(entry["wrapped_dek"]),
                )
                return pt.decode("utf-8")
            except EncryptionError as exc:
                raise SecretStoreError(f"Failed to decrypt '{name}'") from exc

    def put_secret(self, name: str, value: str) -> None:
        with self._lock:
            data = self._load()
            ct, wdek = self._envelope.encrypt(value.encode("utf-8"))
            data.setdefault("secrets", {})[name] = {
                "ciphertext": base64_encode(ct),
                "wrapped_dek": base64_encode(wdek),
            }
            self._save(data)

    def delete_secret(self, name: str) -> None:
        with self._lock:
            data = self._load()
            data.get("secrets", {}).pop(name, None)
            self._save(data)

    def has_secret(self, name: str) -> bool:
        with self._lock:
            return name in self._load().get("secrets", {})

    def describe(self) -> dict[str, Any]:
        return {"backend": "local_encrypted", "path": str(self.path)}


# ---------------------------------------------------------------------------
# Env / Docker / K8s file
# ---------------------------------------------------------------------------


class _FileOrEnvStore:
    """Read-only store backed by an env var or mounted file path."""

    def __init__(self, env_var: str, file_path: Optional[str] = None) -> None:
        self.env_var = env_var
        self.file_path = file_path

    def _read(self) -> Optional[str]:
        v = os.environ.get(self.env_var)
        if v:
            return v
        if self.file_path and os.path.exists(self.file_path):
            return Path(self.file_path).read_text(encoding="utf-8").strip()
        return None

    def get_secret(self, name: str) -> str:
        v = self._read()
        if not v:
            raise SecretNotFoundError(name)
        return v

    def put_secret(self, name: str, value: str) -> None:
        raise SecretStoreError(
            f"Backend {self.__class__.__name__} is read-only; "
            "use a writable backend (local_encrypted/vault/aws_sm/azure_kv/gcp_sm) "
            "to store the API key through the onboarding flow."
        )

    def delete_secret(self, name: str) -> None:
        raise SecretStoreError(f"Backend {self.__class__.__name__} is read-only")

    def has_secret(self, name: str) -> bool:
        return self._read() is not None

    def describe(self) -> dict[str, Any]:
        return {
            "backend": self.__class__.__name__,
            "env_var": self.env_var,
            "file_path": self.file_path,
        }


class EnvSecretStore(_FileOrEnvStore):
    def __init__(self) -> None:
        super().__init__(env_var="DEHASHED_API_KEY", file_path=None)


class DockerSecretStore(_FileOrEnvStore):
    def __init__(self) -> None:
        super().__init__(env_var="DEHASHED_API_KEY", file_path="/run/secrets/dehashed_api_key")


class K8sSecretStore(_FileOrEnvStore):
    def __init__(self) -> None:
        super().__init__(env_var="DEHASHED_API_KEY", file_path="/etc/secrets/dehashed_api_key")


# ---------------------------------------------------------------------------
# Cloud / Vault stores (lazy import to avoid hard runtime deps)
# ---------------------------------------------------------------------------


class AWSSecretsManagerStore:
    def __init__(self) -> None:
        try:
            import boto3  # noqa: F401
        except ImportError as exc:  # pragma: no cover
            raise SecretStoreError("boto3 not installed") from exc
        self._client = None

    def _client_(self):
        if self._client is None:
            import boto3
            self._client = boto3.client("secretsmanager")
        return self._client

    def _arn(self, name: str) -> str:
        # We expect secrets named "/exposure-sentinel/<name>"
        return f"/exposure-sentinel/{name}"

    def get_secret(self, name: str) -> str:
        try:
            r = self._client_().get_secret_value(SecretId=self._arn(name))
        except Exception as exc:  # noqa: BLE001
            raise SecretNotFoundError(name) from exc
        return r.get("SecretString", "")

    def put_secret(self, name: str, value: str) -> None:
        try:
            self._client_().create_secret(Name=self._arn(name), SecretString=value)
        except Exception as exc:  # noqa: BLE001
            # If it already exists, update
            try:
                self._client_().put_secret_value(SecretId=self._arn(name), SecretString=value)
            except Exception as exc2:  # noqa: BLE001
                raise SecretStoreError(str(exc2)) from exc2

    def delete_secret(self, name: str) -> None:
        try:
            self._client_().delete_secret(SecretId=self._arn(name), ForceDeleteWithoutRecovery=True)
        except Exception as exc:  # noqa: BLE001
            raise SecretStoreError(str(exc)) from exc

    def has_secret(self, name: str) -> bool:
        try:
            self._client_().describe_secret(SecretId=self._arn(name))
            return True
        except Exception:  # noqa: BLE001
            return False

    def describe(self) -> dict[str, Any]:
        return {"backend": "aws_sm"}


class AzureKeyVaultStore:
    def __init__(self) -> None:
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.secrets import SecretClient
        except ImportError as exc:  # pragma: no cover
            raise SecretStoreError("azure-identity/keyvault not installed") from exc
        url = os.environ.get("AZURE_KEY_VAULT_URL", "")
        if not url:
            raise SecretStoreError("AZURE_KEY_VAULT_URL must be set")
        self._client = SecretClient(vault_url=url, credential=DefaultAzureCredential())

    def get_secret(self, name: str) -> str:
        try:
            return self._client.get_secret(name).value or ""
        except Exception as exc:  # noqa: BLE001
            raise SecretNotFoundError(name) from exc

    def put_secret(self, name: str, value: str) -> None:
        self._client.set_secret(name, value)

    def delete_secret(self, name: str) -> None:
        try:
            poller = self._client.begin_delete_secret(name)
            poller.wait()
        except Exception as exc:  # noqa: BLE001
            raise SecretStoreError(str(exc)) from exc

    def has_secret(self, name: str) -> bool:
        try:
            self._client.get_secret(name)
            return True
        except Exception:  # noqa: BLE001
            return False

    def describe(self) -> dict[str, Any]:
        return {"backend": "azure_kv"}


class GCPSecretManagerStore:
    def __init__(self) -> None:
        try:
            from google.cloud import secretmanager
        except ImportError as exc:  # pragma: no cover
            raise SecretStoreError("google-cloud-secret-manager not installed") from exc
        self.project = os.environ.get("GCP_PROJECT", "")
        if not self.project:
            raise SecretStoreError("GCP_PROJECT must be set")
        self._client = secretmanager.SecretManagerServiceClient()

    def _name(self, n: str) -> str:
        return f"projects/{self.project}/secrets/{n}/versions/latest"

    def get_secret(self, name: str) -> str:
        try:
            r = self._client.access_secret_version(request={"name": self._name(name)})
            return r.payload.data.decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            raise SecretNotFoundError(name) from exc

    def put_secret(self, name: str, value: str) -> None:
        # Implementation omitted for brevity; create secret + add version.
        raise SecretStoreError("GCP SM write path requires project-specific IAM setup")

    def delete_secret(self, name: str) -> None:
        try:
            self._client.delete_secret(request={"name": f"projects/{self.project}/secrets/{name}"})
        except Exception as exc:  # noqa: BLE001
            raise SecretStoreError(str(exc)) from exc

    def has_secret(self, name: str) -> bool:
        try:
            self._client.get_secret(request={"name": f"projects/{self.project}/secrets/{name}"})
            return True
        except Exception:  # noqa: BLE001
            return False

    def describe(self) -> dict[str, Any]:
        return {"backend": "gcp_sm"}


class VaultStore:
    def __init__(self) -> None:
        try:
            import hvac
        except ImportError as exc:  # pragma: no cover
            raise SecretStoreError("hvac not installed") from exc
        url = os.environ.get("VAULT_ADDR", "")
        if not url:
            raise SecretStoreError("VAULT_ADDR must be set")
        token = os.environ.get("VAULT_TOKEN", "")
        self._client = hvac.Client(url=url, token=token)
        self._mount = os.environ.get("VAULT_KV_MOUNT", "secret")

    def _path(self, n: str) -> str:
        return f"exposure-sentinel/{n}"

    def get_secret(self, name: str) -> str:
        try:
            r = self._client.secrets.kv.v2.read_secret_version(
                path=self._path(name), mount_point=self._mount
            )
            return r["data"]["data"]["value"]
        except Exception as exc:  # noqa: BLE001
            raise SecretNotFoundError(name) from exc

    def put_secret(self, name: str, value: str) -> None:
        self._client.secrets.kv.v2.create_or_update_secret(
            path=self._path(name), secret={"value": value}, mount_point=self._mount
        )

    def delete_secret(self, name: str) -> None:
        try:
            self._client.secrets.kv.v2.delete_metadata_for_all_versions(
                path=self._path(name), mount_point=self._mount
            )
        except Exception as exc:  # noqa: BLE001
            raise SecretStoreError(str(exc)) from exc

    def has_secret(self, name: str) -> bool:
        try:
            self._client.secrets.kv.v2.read_secret_version(
                path=self._path(name), mount_point=self._mount
            )
            return True
        except Exception:  # noqa: BLE001
            return False

    def describe(self) -> dict[str, Any]:
        return {"backend": "vault", "mount": self._mount}


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------


_store: Optional[SecretsStore] = None
_store_lock = threading.Lock()


def get_secrets_store() -> SecretsStore:
    global _store
    if _store is not None:
        return _store
    with _store_lock:
        if _store is None:
            _store = _build_store()
        return _store


def _build_store() -> SecretsStore:
    settings = get_settings()
    backend = settings.secrets_backend
    factories = {
        "local_encrypted": LocalEncryptedStore,
        "env": EnvSecretStore,
        "docker_secret": DockerSecretStore,
        "k8s_secret": K8sSecretStore,
        "aws_sm": AWSSecretsManagerStore,
        "azure_kv": AzureKeyVaultStore,
        "gcp_sm": GCPSecretManagerStore,
        "vault": VaultStore,
    }
    factory = factories.get(backend)
    if not factory:
        raise SecretStoreError(f"Unknown secrets backend: {backend}")
    return factory()


def reset_store_for_tests() -> None:
    global _store
    with _store_lock:
        _store = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def base64_encode(b: bytes) -> str:
    import base64 as _b64
    return _b64.b64encode(b).decode("ascii")


def base64_decode(s: str) -> bytes:
    import base64 as _b64
    return _b64.b64decode(s.encode("ascii"))


def mask_api_key(key: str) -> str:
    """Return a masked representation such as ``dh_****8F2A``."""
    if not key:
        return ""
    if len(key) <= 8:
        return "****"
    prefix = key[:3]
    suffix = key[-4:]
    return f"{prefix}{'*' * 4}{suffix}"
