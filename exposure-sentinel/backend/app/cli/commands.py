"""Exposure Sentinel CLI.

Implements the documented onboarding flow:

    $ exposure-sentinel setup

    No DeHashed API key is configured.

    Enter your DeHashed API key:
    [hidden input]

    Validating DeHashed API credentials…

    Connection successful.
    API key stored securely.
    DeHashed monitoring is now enabled.

Uses ``getpass`` for masked input — the key is never echoed to the terminal
and never logged.
"""
from __future__ import annotations

import asyncio
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

from app.config import get_settings
from app.dehashed.client import DehashedClient
from app.dehashed.exceptions import DehashedError, DehashedErrorCategory

app = typer.Typer(help="Exposure Sentinel CLI", no_args_is_help=True)
console = Console()


# ----------------------------------------------------------------- helpers
async def _get_session():
    from app.db.session import db_session
    return db_session()


def _bootstrap_admin_if_needed(session) -> tuple[str, str, str]:
    """Ensure a default org + admin user exist for CLI-only local use.

    Returns (org_id, user_id, email). In a real deployment this is done via
    migrations / an admin invite flow.
    """
    from app.models.user import Organization, User, UserOrganization
    from app.security.rbac import Role
    from passlib.context import CryptContext
    from sqlalchemy import select

    pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")

    org_id = "default"
    org = session.get(Organization, org_id) if hasattr(session, "get") else None
    if org is None:
        # try select
        org = session.scalar(select(Organization).where(Organization.id == org_id))
    if not org:
        org = Organization(id=org_id, name="Default Organization")
        session.add(org)
        session.flush()

    user_id = "cli-admin"
    user = session.scalar(select(User).where(User.id == user_id))
    if not user:
        user = User(
            id=user_id,
            email="admin@local.sentinel",
            password_hash=pwd.hash("changeme-local-only"),
            full_name="CLI Admin",
            is_active=True,
            is_superadmin=True,
        )
        session.add(user)
        session.flush()
        link = UserOrganization(user_id=user.id, org_id=org.id, role=Role.ADMIN)
        session.add(link)
    session.commit()
    return org.id, user.id, user.email


# ----------------------------------------------------------------- setup
@app.command()
def setup(
    env: Optional[str] = typer.Option(None, help="Path to .env file to load first"),
):
    """First-run secure setup wizard."""
    if env:
        from dotenv import load_dotenv
        load_dotenv(env)

    console.print("\n[bold cyan]Exposure Sentinel — First-run setup[/bold cyan]\n")

    from app.security.secrets_store import (
        DEHASHED_KEY_NAME,
        SecretNotFoundError,
        get_secrets_store,
        mask_api_key,
    )

    store = get_secrets_store()

    already = False
    try:
        store.get_secret(DEHASHED_KEY_NAME)
        already = True
    except SecretNotFoundError:
        pass
    except Exception as e:  # noqa: BLE001
        console.print(f"[red]Secrets backend unavailable: {e}[/red]")
        raise typer.Exit(1)

    if already:
        console.print(
            "[yellow]A DeHashed API key is already configured.[/yellow] "
            f"({mask_api_key(store.get_secret(DEHASHED_KEY_NAME))})"
        )
        if not Confirm.ask("Replace it?", default=False):
            console.print("Setup cancelled; existing key retained.")
            return

    console.print("No DeHashed API key is configured.\n")
    key = getpass.getpass("Enter your DeHashed API key: ")
    if not key or len(key) < 12:
        console.print("[red]Key too short. Aborting.[/red]")
        raise typer.Exit(1)

    console.print("\nValidating DeHashed API credentials…")
    client = DehashedClient(api_key=key)
    try:
        client.validate_key()
    except DehashedError as e:
        console.print(f"\n[red]Connection failed: {e.human_message}[/red]")
        console.print(f"[dim]Error category: {e.category.value}[/dim]\n")
        console.print("Please verify your DeHashed subscription and enter a valid key.")
        raise typer.Exit(1)

    store.put_secret(DEHASHED_KEY_NAME, key)
    console.print("\n[green]Connection successful.[/green]")
    console.print("API key stored securely.")
    console.print("DeHashed monitoring is now enabled.")
    console.print(f"\nConfigured key: [cyan]{mask_api_key(key)}[/cyan]")


# ----------------------------------------------------------------- status
@app.command()
def status():
    """Show current configuration status (masked only)."""
    from app.security.secrets_store import (
        DEHASHED_KEY_NAME,
        SecretNotFoundError,
        get_secrets_store,
        mask_api_key,
    )

    store = get_secrets_store()
    try:
        key = store.get_secret(DEHASHED_KEY_NAME)
        console.print(f"DeHashed API key: [cyan]{mask_api_key(key)}[/cyan]")
        console.print(f"Secrets backend: {store.describe()}")
    except SecretNotFoundError:
        console.print("[yellow]No DeHashed API key configured.[/yellow]")


# ----------------------------------------------------------------- test
@app.command()
def test_connection():
    """Run a real authenticated request to DeHashed."""
    from app.security.secrets_store import SecretNotFoundError, get_secrets_store

    store = get_secrets_store()
    try:
        key = store.get_secret(DEHASHED_KEY_NAME)
    except SecretNotFoundError:
        console.print("[red]No API key configured. Run `exposure-sentinel setup` first.[/red]")
        raise typer.Exit(1)

    console.print("Validating DeHashed API credentials…")
    client = DehashedClient(api_key=key)
    try:
        client.validate_key()
        console.print("[green]Connection successful.[/green]")
    except DehashedError as e:
        console.print(f"[red]Connection failed: {e.human_message}[/red]")
        console.print(f"[dim]Error category: {e.category.value}[/dim]")
        raise typer.Exit(1)


# ----------------------------------------------------------------- remove
@app.command()
def remove_key():
    """Remove the configured API key (immediately disables searches)."""
    from app.security.secrets_store import DEHASHED_KEY_NAME, get_secrets_store

    if not Confirm.ask("Remove the DeHashed API key? This disables all scans.", default=False):
        return
    store = get_secrets_store()
    try:
        store.delete_secret(DEHASHED_KEY_NAME)
        console.print("[green]API key removed. DeHashed searches disabled.[/green]")
    except Exception as e:  # noqa: BLE001
        console.print(f"[red]Failed: {e}[/red]")
        raise typer.Exit(1)


# ----------------------------------------------------------------- scan
@app.command()
def scan(
    domain: Optional[str] = typer.Option(None, help="Restrict to a verified domain"),
    reason: str = typer.Option(..., "--reason", "-r", help="Investigation reason / ticket #"),
):
    """Run an exposure scan against the verified scope."""
    async def _run():
        from app.services.exposure_scanner import ExposureScanner
        async with await _get_session() as session:
            org_id, user_id, _ = _bootstrap_admin_if_needed(session)
            scanner = ExposureScanner(session)
            scope = [domain] if domain else None
            result = await scanner.run(
                org_id=org_id, user_id=user_id, investigation_reason=reason, scope_override=scope
            )
            console.print(
                f"\n[green]Scan {result.id} completed.[/green]\n"
                f"  Records found: {result.records_found}\n"
                f"  New records:   {result.new_records}\n"
                f"  Status:        {result.status.value}\n"
            )
    asyncio.run(_run())


# ----------------------------------------------------------------- domains
@app.command()
def add_domain(domain: str = typer.Argument(..., help="Domain to register")):
    """Register a domain and print the DNS TXT challenge."""
    async def _run():
        from app.services.domain_verification import DomainVerificationService
        async with await _get_session() as session:
            org_id, user_id, _ = _bootstrap_admin_if_needed(session)
            svc = DomainVerificationService(session)
            row, ch = await svc.register(org_id=org_id, domain=domain, user_id=user_id)
            await session.commit()
            console.print(f"\nDomain [cyan]{domain}[/cyan] registered (pending verification).")
            console.print("\nPublish this DNS TXT record:\n")
            console.print(f"  Name:  [bold]{ch.txt_record_name}[/bold]")
            console.print(f"  Value: [bold]{ch.txt_record_value}[/bold]\n")
            console.print(f"Then run: [cyan]exposure-sentinel verify-domain {row.id}[/cyan]")
    asyncio.run(_run())


@app.command()
def verify_domain(domain_id: int = typer.Argument(..., help="Domain DB id")):
    """Verify a pending domain via DNS TXT challenge."""
    async def _run():
        from app.services.domain_verification import DomainVerificationError, DomainVerificationService
        async with await _get_session() as session:
            svc = DomainVerificationService(session)
            try:
                row, ok = await svc.verify(domain_id)
                await session.commit()
            except DomainVerificationError as e:
                console.print(f"[red]{e}[/red]")
                raise typer.Exit(1)
            if ok:
                console.print(f"[green]Domain {row.domain} verified![/green]")
            else:
                console.print("[yellow]TXT record not found. Wait for DNS propagation and retry.[/yellow]")
    asyncio.run(_run())


@app.command()
def list_domains():
    """List registered domains and their status."""
    async def _run():
        from app.models.domain import VerifiedDomain
        from sqlalchemy import select
        async with await _get_session() as session:
            org_id, _, _ = _bootstrap_admin_if_needed(session)
            rows = await session.scalars(
                select(VerifiedDomain).where(VerifiedDomain.org_id == org_id)
            )
            table = Table("ID", "Domain", "Status", "Verified At")
            for r in rows:
                table.add_row(
                    str(r.id), r.domain, r.status.value,
                    r.verified_at.isoformat() if r.verified_at else "—",
                )
            console.print(table)
    asyncio.run(_run())


if __name__ == "__main__":
    app()
