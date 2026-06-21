"""MCP server exposing Exposure Sentinel tools to an LLM agent.

CRITICAL: the LLM agent NEVER receives:
- The DeHashed API key (the connector reads it from the secrets store on demand)
- Plaintext passwords (always masked by the redaction layer)
- Raw DeHashed responses (always normalized + scope-filtered + redacted)
- Full sensitive personal information (masked by redaction layer)

Each tool is a thin wrapper around backend services. The tools take only
non-sensitive parameters (domain names, scan IDs, investigation reasons).
"""
from __future__ import annotations

import json
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import get_principal
from app.db.session import get_db
from app.models.domain import AuthorizedEmail, DomainStatus, VerifiedDomain
from app.schemas import AgentReply
from app.security.rbac import Principal, Role, require_roles
from app.security.redaction import redact_record
from app.services.api_keys import ApiKeyService
from app.services.exposure_scanner import ExposureScanner
from sqlalchemy import select

router = APIRouter(prefix="/api/v1/mcp", tags=["mcp"])


# ----------------------------------------------------------------- tool schemas
TOOLS = [
    {
        "name": "configure_dehashed_api_key",
        "description": (
            "Onboard a DeHashed API key. The key MUST be provided through the "
            "secure backend input channel (HTTPS password field or getpass), "
            "NOT through the LLM prompt. This tool only triggers the validation "
            "and storage flow; the actual key never enters LLM context."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "admin_confirmation": {
                    "type": "boolean",
                    "description": "Must be true; only admins may configure keys."
                }
            },
            "required": ["admin_confirmation"],
        },
    },
    {
        "name": "validate_dehashed_connection",
        "description": "Run a real authenticated request to DeHashed and report status.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "replace_dehashed_api_key",
        "description": "Replace the current API key. Key is provided through secure channel only.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "remove_dehashed_api_key",
        "description": "Remove the API key. Disables all DeHashed searches immediately.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_dehashed_connection_status",
        "description": "Return masked API key + last validation time. Never returns the key value.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "register_domain",
        "description": "Register a domain for monitoring. Admin only.",
        "inputSchema": {
            "type": "object",
            "properties": {"domain": {"type": "string"}},
            "required": ["domain"],
        },
    },
    {
        "name": "verify_domain",
        "description": "Verify domain ownership via DNS TXT challenge.",
        "inputSchema": {
            "type": "object",
            "properties": {"domain_id": {"type": "integer"}},
            "required": ["domain_id"],
        },
    },
    {
        "name": "search_authorized_domain",
        "description": (
            "Search exposure records for a domain that has been verified in the "
            "org scope. Returns redacted, scope-filtered records only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "investigation_reason": {"type": "string"},
            },
            "required": ["domain", "investigation_reason"],
        },
    },
    {
        "name": "search_authorized_email",
        "description": (
            "Search exposure records for an email that is on the org's authorized "
            "investigation list. Returns redacted records only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "email": {"type": "string"},
                "investigation_reason": {"type": "string"},
            },
            "required": ["email", "investigation_reason"],
        },
    },
    {
        "name": "list_data_wells",
        "description": "List DeHashed Data Wells (breach/collection metadata).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "get_data_well_metadata",
        "description": "Get metadata for a specific Data Well.",
        "inputSchema": {
            "type": "object",
            "properties": {"data_well_id": {"type": "string"}},
            "required": ["data_well_id"],
        },
    },
    {
        "name": "compare_with_previous_scan",
        "description": "Diff a scan against the previous successful scan for the org.",
        "inputSchema": {
            "type": "object",
            "properties": {"scan_id": {"type": "string"}},
            "required": ["scan_id"],
        },
    },
    {
        "name": "calculate_exposure_risk",
        "description": "Compute severity score & bucket for a given record set.",
        "inputSchema": {
            "type": "object",
            "properties": {"records": {"type": "array"}},
            "required": ["records"],
        },
    },
    {
        "name": "create_incident",
        "description": "Create an incident record from a scan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_id": {"type": "string"},
                "title": {"type": "string"},
                "summary": {"type": "string"},
            },
            "required": ["scan_id", "title", "summary"],
        },
    },
    {
        "name": "send_security_alert",
        "description": "Fan-out an alert to configured integrations (Slack/Teams/Jira/SNOW/Splunk/Sentinel).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "severity": {"type": "string"},
                "summary": {"type": "string"},
            },
            "required": ["title", "severity", "summary"],
        },
    },
]


@router.get("/tools")
async def list_tools():
    return {"tools": TOOLS}


@router.post("/tools/{name}")
async def invoke_tool(
    name: str,
    payload: dict[str, Any] | None = None,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    payload = payload or {}
    handler = _HANDLERS.get(name)
    if not handler:
        raise HTTPException(404, f"Unknown tool: {name}")
    return await handler(session, principal, payload)


# ----------------------------------------------------------------- handlers
async def _configure_dehashed_api_key(session, principal, payload):
    """The LLM calls this only to OPEN the secure onboarding channel.
    The actual key MUST come from the masked input form, not the LLM."""
    if not any(r.value == "admin" for r in principal.roles):
        raise HTTPException(403, "Only admins may configure API keys.")
    return {
        "message": (
            "To configure the DeHashed API key, complete the secure onboarding "
            "form at /setup. The key is never accepted via this tool."
        ),
        "requires_input": True,
        "input_type": "api_key",
    }


async def _validate_dehashed_connection(session, principal, payload):
    svc = ApiKeyService(session)
    success, masked, err = await svc.test_connection(
        org_id=principal.org_id, principal=principal
    )
    return {"success": success, "masked": masked, "error_category": err}


async def _replace_dehashed_api_key(session, principal, payload):
    if not any(r.value == "admin" for r in principal.roles):
        raise HTTPException(403, "Only admins may replace API keys.")
    return {
        "message": "Use the secure API key management page to replace the key.",
        "requires_input": True,
        "input_type": "api_key",
    }


async def _remove_dehashed_api_key(session, principal, payload):
    if not any(r.value == "admin" for r in principal.roles):
        raise HTTPException(403, "Only admins may remove API keys.")
    svc = ApiKeyService(session)
    ok, err = await svc.remove_key(org_id=principal.org_id, principal=principal)
    return {"success": ok, "error_category": err}


async def _get_dehashed_connection_status(session, principal, payload):
    svc = ApiKeyService(session)
    return await svc.status(principal.org_id)


async def _register_domain(session, principal, payload):
    from app.services.domain_verification import (
        DomainVerificationError,
        DomainVerificationService,
    )
    if not any(r.value == "admin" for r in principal.roles):
        raise HTTPException(403, "Only admins may register domains.")
    svc = DomainVerificationService(session)
    try:
        row, ch = await svc.register(
            org_id=principal.org_id,
            domain=payload["domain"],
            user_id=principal.user_id,
        )
        await session.commit()
    except DomainVerificationError as e:
        raise HTTPException(400, str(e))
    return {
        "domain": row.domain,
        "status": row.status.value,
        "challenge": {
            "id": ch.id,
            "txt_record_name": ch.txt_record_name,
            "txt_record_value": ch.txt_record_value,
            "expires_at": ch.expires_at.isoformat(),
        },
    }


async def _verify_domain(session, principal, payload):
    from app.services.domain_verification import (
        DomainVerificationError,
        DomainVerificationService,
    )
    svc = DomainVerificationService(session)
    try:
        row, ok = await svc.verify(int(payload["domain_id"]))
        await session.commit()
    except DomainVerificationError as e:
        raise HTTPException(400, str(e))
    return {"domain": row.domain, "verified": ok, "status": row.status.value}


async def _search_authorized_domain(session, principal, payload):
    """LLM-driven domain search. The domain MUST be verified in the org scope."""
    from app.dehashed.connector import DehashedConnector
    svc = ApiKeyService(session)
    if not await svc.is_configured(principal.org_id):
        raise HTTPException(503, "DeHashed API key not configured.")
    domain = payload["domain"].lower()
    domains = await session.scalars(
        select(VerifiedDomain).where(
            VerifiedDomain.org_id == principal.org_id,
            VerifiedDomain.status == DomainStatus.VERIFIED,
        )
    )
    verified = {d.domain.lower() for d in domains}
    if domain not in verified:
        raise HTTPException(403, f"Domain '{domain}' is not in the verified org scope.")
    emails = await session.scalars(
        select(AuthorizedEmail.email).where(AuthorizedEmail.org_id == principal.org_id)
    )
    connector = DehashedConnector()
    records = connector.search_domain(domain, verified, {e.lower() for e in emails})
    return {"records": records, "count": len(records)}


async def _search_authorized_email(session, principal, payload):
    from app.dehashed.connector import DehashedConnector
    svc = ApiKeyService(session)
    if not await svc.is_configured(principal.org_id):
        raise HTTPException(503, "DeHashed API key not configured.")
    email = payload["email"].lower()
    authorized = await session.scalar(
        select(AuthorizedEmail).where(
            AuthorizedEmail.org_id == principal.org_id,
            AuthorizedEmail.email == email,
        )
    )
    if not authorized:
        raise HTTPException(403, f"Email '{email}' is not on the authorized investigation list.")
    connector = DehashedConnector()
    records = connector.search_email(email, {email})
    return {"records": records, "count": len(records)}


async def _list_data_wells(session, principal, payload):
    from app.dehashed.connector import DehashedConnector
    svc = ApiKeyService(session)
    if not await svc.is_configured(principal.org_id):
        raise HTTPException(503, "DeHashed API key not configured.")
    wells = DehashedConnector().list_data_wells()
    return {
        "data_wells": [
            {"id": w.id, "name": w.name, "date": w.date.isoformat() if w.date else None}
            for w in wells
        ]
    }


async def _get_data_well_metadata(session, principal, payload):
    wells_resp = await _list_data_wells(session, principal, payload)
    for w in wells_resp["data_wells"]:
        if w["id"] == payload["data_well_id"]:
            return w
    raise HTTPException(404, "Data Well not found")


async def _compare_with_previous_scan(session, principal, payload):
    from app.models.scan import ExposureRecord, Scan, ScanStatus
    scan = await session.get(Scan, payload["scan_id"])
    if not scan or scan.org_id != principal.org_id:
        raise HTTPException(404, "Scan not found")
    prev = await session.scalar(
        select(Scan).where(
            Scan.org_id == principal.org_id,
            Scan.status == ScanStatus.SUCCEEDED,
            Scan.id != scan.id,
            Scan.finished_at < (scan.finished_at or scan.started_at),
        ).order_by(Scan.finished_at.desc())
    )
    cur_records = await session.scalars(
        select(ExposureRecord).where(ExposureRecord.scan_id == scan.id)
    )
    cur = {r.email: r for r in cur_records}
    prev_emails: set[str] = set()
    if prev:
        prev_rows = await session.scalars(
            select(ExposureRecord).where(ExposureRecord.scan_id == prev.id)
        )
        prev_emails = {r.email for r in prev_rows}
    new_emails = [e for e in cur.keys() if e not in prev_emails]
    return {
        "current_scan_id": scan.id,
        "previous_scan_id": prev.id if prev else None,
        "new_emails": new_emails,
        "new_count": len(new_emails),
        "total_current": len(cur),
    }


async def _calculate_exposure_risk(session, principal, payload):
    from app.services.severity import calculate_severity
    out = []
    for r in payload.get("records", []):
        score, sev = calculate_severity(r)
        out.append({"email": r.get("email"), "score": score, "severity": sev.value})
    return {"results": out}


async def _create_incident(session, principal, payload):
    from app.models.scan import Incident, Scan, Severity
    from app.services.severity import build_recommendations
    scan = await session.get(Scan, payload["scan_id"])
    if not scan or scan.org_id != principal.org_id:
        raise HTTPException(404, "Scan not found")
    records = await session.scalars(
        select(ExposureRecord).where(ExposureRecord.scan_id == scan.id)
    )
    rec_list = [r.__dict__ for r in records]
    incident = Incident(
        org_id=principal.org_id,
        scan_id=scan.id,
        created_by_user_id=principal.user_id,
        title=payload["title"],
        summary=payload["summary"],
        severity=Severity.HIGH,
        recommendations=json.dumps(build_recommendations(rec_list)),
    )
    session.add(incident)
    await session.commit()
    return {"incident_id": incident.id}


async def _send_security_alert(session, principal, payload):
    from app.integrations import Alert, send_alert
    alert = Alert(
        title=payload["title"],
        severity=payload["severity"],
        summary=payload["summary"],
        org_id=principal.org_id,
    )
    results = await send_alert(alert)
    return {"results": results}


_HANDLERS = {
    "configure_dehashed_api_key": _configure_dehashed_api_key,
    "validate_dehashed_connection": _validate_dehashed_connection,
    "replace_dehashed_api_key": _replace_dehashed_api_key,
    "remove_dehashed_api_key": _remove_dehashed_api_key,
    "get_dehashed_connection_status": _get_dehashed_connection_status,
    "register_domain": _register_domain,
    "verify_domain": _verify_domain,
    "search_authorized_domain": _search_authorized_domain,
    "search_authorized_email": _search_authorized_email,
    "list_data_wells": _list_data_wells,
    "get_data_well_metadata": _get_data_well_metadata,
    "compare_with_previous_scan": _compare_with_previous_scan,
    "calculate_exposure_risk": _calculate_exposure_risk,
    "create_incident": _create_incident,
    "send_security_alert": _send_security_alert,
}
