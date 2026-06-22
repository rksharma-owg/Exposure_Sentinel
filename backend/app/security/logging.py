"""Structured logging with secret scrubbing.

Defence-in-depth: even if a developer accidentally passes the API key into a
log call, the ``SecretScrubberFilter`` rewrites any string that looks like a
DeHashed key (or any registered secret fingerprint) to ``[REDACTED]`` before
it leaves the process.
"""
from __future__ import annotations

import logging
import re
import threading
from typing import Iterable

import structlog


_SECRET_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"dh_[A-Za-z0-9_-]{20,}"),  # typical DeHashed key prefix
    re.compile(r"(?i)api[_-]?key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{20,}"),
]
_registered: list[str] = []
_registered_lock = threading.Lock()


def register_secret_for_scrubbing(value: str) -> None:
    """Register a runtime secret value (e.g. the loaded DeHashed key) so that
    any accidental occurrence in a log line is scrubbed.
    """
    if not value or len(value) < 8:
        return
    with _registered_lock:
        if value not in _registered:
            _registered.append(value)


def _scrub(value: str) -> str:
    if not isinstance(value, str):
        return value
    out = value
    with _registered_lock:
        for s in _registered:
            if s and s in out:
                out = out.replace(s, "[REDACTED]")
    for p in _SECRET_PATTERNS:
        out = p.sub("[REDACTED]", out)
    return out


class SecretScrubberFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            try:
                record.args = tuple(_scrub(str(a)) for a in record.args)
            except Exception:  # noqa: BLE001
                pass
        if isinstance(record.msg, str):
            record.msg = _scrub(record.msg)
        return True


def configure_logging() -> None:
    settings = structlog.get_config()
    logging.basicConfig(level=logging.INFO)
    root = logging.getLogger()
    root.addFilter(SecretScrubberFilter())
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            _structlog_scrub,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
        **{k: v for k, v in settings.items() if k not in ("processors", "wrapper_class")},
    )


def _structlog_scrub(_logger, _method, event_dict):
    return {k: _scrub(v) if isinstance(v, str) else v for k, v in event_dict.items()}


def get_logger(name: str | None = None) -> structlog.BoundLogger:
    return structlog.get_logger(name)
