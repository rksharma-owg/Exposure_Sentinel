"""Typed DeHashed HTTP client.

This is the only component that may access the plaintext API key. The key is
fetched on demand from the secrets store and held in a local variable only
for the duration of the HTTP request. After the response is parsed, the
variable goes out of scope.

Endpoints used (official DeHashed API):
- ``GET  /search``     – search entries. Query param ``query`` accepts the
                         DeHashed query DSL e.g. ``email:foo@example.com``.
- ``GET  /datawells``  – list Data Wells (collections / breaches) metadata.

Authentication: ``Authorization: Bearer <api_key>`` (DeHashed v2 API).
"""
from __future__ import annotations

import re
from typing import Any, Optional

import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from app.config import get_settings
from app.dehashed.exceptions import (
    DehashedError,
    DehashedErrorCategory,
)
from app.dehashed.schemas import (
    DehashedEntry,
    DehashedSearchResponse,
    DataWell,
)
from app.security.logging import get_logger
from app.security.secrets_store import (
    DEHASHED_KEY_NAME,
    SecretNotFoundError,
    get_secrets_store,
)


# Allow only DeHashed query DSL characters. This blocks query injection.
_QUERY_PATTERN = re.compile(
    r"^[A-Za-z0-9_\-\.\@\:\"\'\(\)\*\s]+$"
)
_ALLOWED_FIELDS = {
    "email", "username", "domain", "ip", "name", "phone",
    "vin", "address", "breach", "database_name", "hashed_password", "password",
}


class DehashedClient:
    """Typed DeHashed API client. Holds no state between calls."""

    def __init__(self, *, api_key: Optional[str] = None, base_url: Optional[str] = None) -> None:
        settings = get_settings()
        self._base_url = (base_url or settings.dehashed_api_base).rstrip("/")
        self._timeout = settings.dehashed_timeout_seconds
        self._explicit_key = api_key
        self._log = get_logger("dehashed.client")

    # --------------------------------------------------------------------- key
    def _get_key(self) -> str:
        if self._explicit_key:
            return self._explicit_key
        try:
            store = get_secrets_store()
            return store.get_secret(DEHASHED_KEY_NAME)
        except SecretNotFoundError as exc:
            raise DehashedError(
                DehashedErrorCategory.INVALID_API_KEY,
                "No API key configured",
            ) from exc

    # ----------------------------------------------------------------- requests
    def _headers(self, key: str) -> dict[str, str]:
        # DeHashed uses Bearer auth with the API key. We never log these headers.
        return {
            "Authorization": f"Bearer {key}",
            "Accept": "application/json",
            "User-Agent": "ExposureSentinel/1.0 (+https://github.com/yourorg/exposure-sentinel)",
        }

    @retry(
        reraise=True,
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=8),
        retry=retry_if_exception_type(httpx.TransportError),
    )
    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        key: str,
    ) -> httpx.Response:
        url = f"{self._base_url}{path}"
        # NOTE: never pass `key` into a log statement. The scrubber filter is a
        # backup, not a primary defence.
        try:
            with httpx.Client(timeout=self._timeout) as c:
                resp = c.request(method, url, params=params, headers=self._headers(key))
            return resp
        except httpx.TransportError as exc:
            raise DehashedError(
                DehashedErrorCategory.NETWORK_FAILURE, str(exc)
            ) from exc
        except Exception as exc:  # noqa: BLE001
            raise DehashedError(
                DehashedErrorCategory.UNKNOWN, str(exc)
            ) from exc

    def _map_http_error(self, resp: httpx.Response) -> DehashedError:
        status = resp.status_code
        if status == 401:
            return DehashedError(DehashedErrorCategory.INVALID_API_KEY)
        if status == 403:
            return DehashedError(DehashedErrorCategory.UNAUTHORIZED)
        if status == 402:
            return DehashedError(DehashedErrorCategory.SUBSCRIPTION_OR_QUOTA)
        if status == 429:
            return DehashedError(DehashedErrorCategory.RATE_LIMIT_EXCEEDED)
        if status in {502, 503, 504}:
            return DehashedError(DehashedErrorCategory.SERVICE_UNAVAILABLE)
        return DehashedError(DehashedErrorCategory.UNKNOWN, f"HTTP {status}")

    # ----------------------------------------------------------------- public
    def validate_key(self) -> bool:
        """Perform a real authenticated request to confirm the key works.

        We hit a low-cost endpoint that requires valid credentials. If the
        server returns 2xx we report success; otherwise we raise with the
        sanitized error category.
        """
        key = self._get_key()
        resp = self._request("GET", "/search", params={"query": "domain:example.invalid"}, key=key)
        if resp.status_code in (200, 400):
            # 200 = ok; 400 = ok-but-bad-query (key still authenticated)
            return True
        raise self._map_http_error(resp)

    def search(self, query: str, *, size: int = 100) -> DehashedSearchResponse:
        """Run a DeHashed search. ``query`` must be a validated DSL string."""
        self._validate_query(query)
        key = self._get_key()
        params = {"query": query, "size": str(min(size, 1000))}
        resp = self._request("GET", "/search", params=params, key=key)
        if resp.status_code != 200:
            raise self._map_http_error(resp)
        return self._parse_search_response(resp.json())

    def list_data_wells(self) -> list[DataWell]:
        key = self._get_key()
        resp = self._request("GET", "/datawells", key=key)
        if resp.status_code != 200:
            raise self._map_http_error(resp)
        body = resp.json()
        items = body.get("datawells") or body.get("data") or body or []
        if isinstance(items, dict):
            items = items.get("items") or list(items.values())
        return [DataWell(**_safe(d)) for d in items]

    # ----------------------------------------------------------------- helpers
    @staticmethod
    def _validate_query(q: str) -> None:
        if not q or len(q) > 1024:
            raise DehashedError(DehashedErrorCategory.BAD_QUERY, "empty or too long")
        if not _QUERY_PATTERN.match(q):
            raise DehashedError(DehashedErrorCategory.BAD_QUERY, "illegal characters")
        # Ensure each field:value pair uses an allowed field.
        for token in re.findall(r"([A-Za-z_]+)\s*:", q):
            if token.lower() not in _ALLOWED_FIELDS:
                raise DehashedError(
                    DehashedErrorCategory.BAD_QUERY, f"field '{token}' not allowed"
                )

    @staticmethod
    def _parse_search_response(body: Any) -> DehashedSearchResponse:
        # DeHashed returns {"entries": [...], "success": true, "balance": N, ...}
        if isinstance(body, dict):
            entries_raw = body.get("entries") or body.get("data") or []
            total = body.get("total") or len(entries_raw)
            balance = body.get("balance")
            request_id = body.get("request_id") or body.get("requestId")
            took = body.get("took") or 0
        else:
            entries_raw = body or []
            total = len(entries_raw)
            balance = None
            request_id = None
            took = 0
        entries: list[DehashedEntry] = []
        for raw in entries_raw:
            if not isinstance(raw, dict):
                continue
            entries.append(DehashedEntry(**_safe(raw)))
        return DehashedSearchResponse(
            raw_entries=entries,
            total_results=total,
            request_id=request_id,
            took_ms=int(took),
            balance=balance,
        )


def _safe(d: dict[str, Any]) -> dict[str, Any]:
    """Drop keys that conflict with Pydantic field aliases."""
    out = {}
    for k, v in d.items():
        if k == "name" and isinstance(v, str):
            out[k] = v
        elif k == "database_name":
            out[k] = v
        elif k in {"extras"}:
            continue
        else:
            out[k] = v
    return out
