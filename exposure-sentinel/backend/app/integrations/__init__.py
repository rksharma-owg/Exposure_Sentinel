"""Integration adapters: Slack / Teams / Jira / ServiceNow / Splunk / Sentinel.

All adapters implement the ``AlertAdapter`` Protocol and accept a pre-formatted
``Alert`` payload. They never see API keys — those are loaded from the secrets
store by name reference. Each adapter is independently toggleable.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional, Protocol, runtime_checkable

import httpx

from app.config import get_settings


@dataclass
class Alert:
    title: str
    severity: str
    summary: str
    recommendations: list[str] = field(default_factory=list)
    incident_id: Optional[str] = None
    scan_id: Optional[str] = None
    org_id: Optional[str] = None


@runtime_checkable
class AlertAdapter(Protocol):
    name: str
    async def send(self, alert: Alert) -> bool: ...


# --------------------------------------------------------------------------- slack
class SlackAdapter:
    name = "slack"

    async def send(self, alert: Alert) -> bool:
        s = get_settings()
        if not s.slack_webhook_url:
            return False
        color = {
            "critical": "#b60205", "high": "#ff0000", "medium": "#ff9f00",
            "low": "#36a64f", "info": "#cccccc",
        }.get(alert.severity, "#cccccc")
        payload = {
            "attachments": [
                {
                    "color": color,
                    "title": alert.title,
                    "text": alert.summary,
                    "fields": [
                        {"title": "Severity", "value": alert.severity, "short": True},
                        {"title": "Incident", "value": alert.incident_id or "—", "short": True},
                    ],
                    "footer": "Exposure Sentinel",
                }
            ]
        }
        if alert.recommendations:
            payload["attachments"][0]["fields"].append(
                {"title": "Recommendations", "value": "\n".join(f"• {r}" for r in alert.recommendations)}
            )
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(s.slack_webhook_url, json=payload)
        return r.status_code == 200


# --------------------------------------------------------------------------- teams
class TeamsAdapter:
    name = "teams"

    async def send(self, alert: Alert) -> bool:
        s = get_settings()
        if not s.teams_webhook_url:
            return False
        payload = {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": alert.title,
            "themeColor": "FF0000",
            "sections": [
                {
                    "activityTitle": alert.title,
                    "activitySubtitle": alert.summary,
                    "facts": [
                        {"name": "Severity", "value": alert.severity},
                        {"name": "Incident", "value": alert.incident_id or "—"},
                    ],
                    "text": "\n".join(f"• {r}" for r in alert.recommendations) or "—",
                }
            ],
        }
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(s.teams_webhook_url, json=payload)
        return r.status_code == 200


# --------------------------------------------------------------------------- jira
class JiraAdapter:
    name = "jira"

    async def send(self, alert: Alert) -> bool:
        s = get_settings()
        if not s.jira_base_url or not s.jira_api_token_ref:
            return False
        store = __import__("app.security.secrets_store", fromlist=["get_secrets_store"]).get_secrets_store()
        try:
            token = store.get_secret(s.jira_api_token_ref)
        except Exception:  # noqa: BLE001
            return False
        payload = {
            "fields": {
                "project": {"key": "SEC"},
                "summary": alert.title,
                "description": alert.summary + "\n\nRecommendations:\n" + "\n".join(alert.recommendations),
                "issuetype": {"name": "Task"},
                "labels": ["exposure-sentinel", alert.severity],
            }
        }
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(
                f"{s.jira_base_url.rstrip('/')}/rest/api/2/issue",
                json=payload,
                headers={"Authorization": f"Bearer {token}"},
            )
        return r.status_code in (200, 201)


# --------------------------------------------------------------------------- servicenow
class ServiceNowAdapter:
    name = "servicenow"

    async def send(self, alert: Alert) -> bool:
        s = get_settings()
        if not s.servicenow_base_url or not s.servicenow_api_token_ref:
            return False
        store = __import__("app.security.secrets_store", fromlist=["get_secrets_store"]).get_secrets_store()
        try:
            token = store.get_secret(s.servicenow_api_token_ref)
        except Exception:  # noqa: BLE001
            return False
        payload = {
            "short_description": alert.title,
            "description": alert.summary,
            "urgency": {"critical": "1", "high": "2", "medium": "3"}.get(alert.severity, "3"),
            "category": "security",
        }
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(
                f"{s.servicenow_base_url.rstrip('/')}/api/now/table/incident",
                json=payload,
                headers={"Authorization": f"Bearer {token}"},
            )
        return r.status_code in (200, 201)


# --------------------------------------------------------------------------- splunk
class SplunkAdapter:
    name = "splunk"

    async def send(self, alert: Alert) -> bool:
        s = get_settings()
        if not s.splunk_hec_url or not s.splunk_hec_token_ref:
            return False
        store = __import__("app.security.secrets_store", fromlist=["get_secrets_store"]).get_secrets_store()
        try:
            token = store.get_secret(s.splunk_hec_token_ref)
        except Exception:  # noqa: BLE001
            return False
        event = {
            "event": {
                "title": alert.title,
                "severity": alert.severity,
                "summary": alert.summary,
                "recommendations": alert.recommendations,
                "incident_id": alert.incident_id,
                "scan_id": alert.scan_id,
                "org_id": alert.org_id,
                "source": "exposure-sentinel",
            },
        }
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(
                s.splunk_hec_url,
                json=event,
                headers={"Authorization": f"Splunk {token}"},
            )
        return r.status_code == 200


# --------------------------------------------------------------------------- sentinel
class SentinelAdapter:
    name = "sentinel"

    async def send(self, alert: Alert) -> bool:
        s = get_settings()
        if not s.sentinel_workspace_id or not s.sentinel_shared_key_ref:
            return False
        store = __import__("app.security.secrets_store", fromlist=["get_secrets_store"]).get_secrets_store()
        try:
            shared_key = store.get_secret(s.sentinel_shared_key_ref)
        except Exception:  # noqa: BLE001
            return False
        import base64, hashlib, hmac, time
        from datetime import datetime, timezone

        date_string = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
        content = json.dumps({
            "Title": alert.title,
            "Severity": alert.severity,
            "Summary": alert.summary,
            "Recommendations": alert.recommendations,
            "IncidentID": alert.incident_id,
            "ScanID": alert.scan_id,
            "OrgID": alert.org_id,
        })
        body = content.encode("utf-8")
        content_length = str(len(body))
        method = "POST"
        resource = "/api/logs"
        headers_string = (
            f"POST\n{content_length}\napplication/json\n{x_date}\n"
        )
        x_date = date_string
        string_to_hash = (
            f"POST\n{content_length}\ntype:application/json\nx-ms-date:{x_date}\n{resource}"
        )
        bytes_to_hash = string_to_hash.encode("utf-8")
        decoded_key = base64.b64decode(shared_key)
        encoded_hash = base64.b64encode(
            hmac.new(decoded_key, bytes_to_hash, digestmod=hashlib.sha256).digest()
        ).decode()
        signature = f"SharedKey {s.sentinel_workspace_id}:{encoded_hash}"
        url = f"https://{s.sentinel_workspace_id}.ods.opinsights.azure.com{resource}?api-version=2016-04-01"
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(
                url,
                content=body,
                headers={
                    "Authorization": signature,
                    "Content-Type": "application/json",
                    "x-ms-date": x_date,
                    "Log-Type": "ExposureSentinel",
                },
            )
        return r.status_code == 200


ADAPTERS: list[AlertAdapter] = [
    SlackAdapter(),
    TeamsAdapter(),
    JiraAdapter(),
    ServiceNowAdapter(),
    SplunkAdapter(),
    SentinelAdapter(),
]


async def send_alert(alert: Alert) -> dict[str, bool]:
    """Fan-out alert to every configured adapter. Returns per-adapter results."""
    results = {}
    for a in ADAPTERS:
        try:
            results[a.name] = await a.send(alert)
        except Exception:  # noqa: BLE001
            results[a.name] = False
    return results
