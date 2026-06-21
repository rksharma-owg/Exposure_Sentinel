"""Agent conversation endpoint.

Implements the conversational onboarding & scan trigger flow described in the
brief. The agent NEVER sees the API key — when the user needs to enter one,
the endpoint returns ``requires_input=True, input_type="api_key"`` so the
frontend shows the masked input form rather than asking the user to paste
the key into the chat.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.auth import get_principal
from app.db.session import get_db
from app.models.domain import DomainStatus, VerifiedDomain
from app.schemas import AgentMessage, AgentReply
from app.security.rbac import Principal
from app.services.api_keys import ApiKeyService
from sqlalchemy import select, func

router = APIRouter(prefix="/api/v1/agent", tags=["agent"])


@router.post("/chat", response_model=AgentReply)
async def agent_chat(
    payload: AgentMessage,
    session: AsyncSession = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    """Stateless conversational router.

    Flow:
    1. If no API key configured → ask for key via secure input.
    2. Else if no verified domains → ask user to add & verify a domain.
    3. Else if user asks to scan → confirm and run.
    """
    key_svc = ApiKeyService(session)
    configured = await key_svc.is_configured(principal.org_id)

    if not configured:
        return AgentReply(
            reply=(
                "No DeHashed API key is currently configured. "
                "Please enter your DeHashed API key to continue."
            ),
            requires_input=True,
            input_type="api_key",
            actions=[{"action": "open_setup_wizard"}],
        )

    verified_count = await session.scalar(
        select(func.count(VerifiedDomain.id)).where(
            VerifiedDomain.org_id == principal.org_id,
            VerifiedDomain.status == DomainStatus.VERIFIED,
        )
    )
    if not verified_count:
        return AgentReply(
            reply=(
                "Your DeHashed connection is active. "
                "Before running a search, add and verify a company domain."
            ),
            requires_input=True,
            input_type="domain",
            actions=[{"action": "open_domain_setup"}],
        )

    msg = (payload.message or "").lower()
    if any(k in msg for k in ("scan", "check", "exposure", "leak", "credential")):
        # Confirm and let the frontend POST to /scans
        return AgentReply(
            reply=(
                f"{verified_count} verified domain(s) ready. "
                "Would you like to run an initial exposure scan?"
            ),
            actions=[{"action": "offer_scan"}],
        )

    return AgentReply(
        reply=(
            "Your DeHashed connection is active and at least one domain is verified. "
            "Ask me to 'scan for exposed credentials' to begin."
        )
    )
