"""Runtime configuration for the CLI.

The CLI can run in three modes:

1. ``standalone`` — pure CLI, no external services. Uses SQLite at
   ``~/.exposure-sentinel/sentinel.db`` and the local encrypted secrets
   store at ``~/.exposure-sentinel/secrets.enc``. Suitable for individual
   analysts and small teams.

2. ``server`` — connects to a remote Exposure Sentinel server (REST API).
   All operations proxy through the server; no local DB is used.

3. ``embedded`` — runs the FastAPI app + worker in-process for local use
   (mainly for development).

Mode selection:
- If ``EXPOSURE_SENTINEL_MODE`` env var is set, use it.
- Else if ``~/.exposure-sentinel/config.toml`` exists, read ``mode`` from it.
- Else default to ``standalone``.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Optional

try:
    import tomllib  # py311+
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore


APP_DIR = Path(os.environ.get("EXPOSURE_SENTINEL_HOME") or str(Path.home() / ".exposure-sentinel"))
CONFIG_PATH = APP_DIR / "config.toml"
DB_PATH = APP_DIR / "sentinel.db"
SECRETS_PATH = APP_DIR / "secrets.enc"


Mode = Literal["standalone", "server", "embedded"]


@dataclass
class CliConfig:
    mode: Mode = "standalone"
    server_url: str = "http://localhost:8000"
    server_token: str = ""
    org_id: str = "default"
    user_id: str = "cli-admin"
    user_email: str = "admin@local.sentinel"
    user_roles: list[str] = None  # type: ignore[assignment]

    def __post_init__(self):
        if self.user_roles is None:
            self.user_roles = ["admin"]

    @property
    def config_path(self) -> Path:
        return CONFIG_PATH

    def save(self) -> None:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        data = {
            "mode": self.mode,
            "server_url": self.server_url,
            "org_id": self.org_id,
            "user_id": self.user_id,
            "user_email": self.user_email,
            "user_roles": self.user_roles,
        }
        # don't persist token to disk by default
        CONFIG_PATH.write_text(_dump_toml(data), encoding="utf-8")
        CONFIG_PATH.chmod(0o600)

    @classmethod
    def load(cls) -> "CliConfig":
        mode_env = os.environ.get("EXPOSURE_SENTINEL_MODE")
        if mode_env in ("standalone", "server", "embedded"):
            cfg = cls(mode=mode_env)  # type: ignore[arg-type]
            # Apply env overrides
            cfg.server_url = os.environ.get("EXPOSURE_SENTINEL_SERVER_URL", cfg.server_url)
            cfg.server_token = os.environ.get("EXPOSURE_SENTINEL_SERVER_TOKEN", cfg.server_token)
            cfg.org_id = os.environ.get("EXPOSURE_SENTINEL_ORG_ID", cfg.org_id)
            return cfg
        if CONFIG_PATH.exists():
            try:
                data = tomllib.loads(CONFIG_PATH.read_text(encoding="utf-8"))
                return cls(
                    mode=data.get("mode", "standalone"),
                    server_url=data.get("server_url", "http://localhost:8000"),
                    server_token=os.environ.get("EXPOSURE_SENTINEL_SERVER_TOKEN", ""),
                    org_id=data.get("org_id", "default"),
                    user_id=data.get("user_id", "cli-admin"),
                    user_email=data.get("user_email", "admin@local.sentinel"),
                    user_roles=data.get("user_roles", ["admin"]),
                )
            except Exception:  # noqa: BLE001
                pass
        return cls()


def _dump_toml(data: dict) -> str:
    """Minimal TOML serializer (avoids extra dependency)."""
    out = []
    for k, v in data.items():
        if isinstance(v, str):
            out.append(f'{k} = "{v}"')
        elif isinstance(v, bool):
            out.append(f"{k} = {str(v).lower()}")
        elif isinstance(v, (int, float)):
            out.append(f"{k} = {v}")
        elif isinstance(v, list):
            items = ", ".join(f'"{i}"' for i in v)
            out.append(f"{k} = [{items}]")
    return "\n".join(out) + "\n"


def ensure_dirs() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
