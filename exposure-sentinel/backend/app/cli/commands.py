"""Exposure Sentinel — professional CLI.

This is the primary interface. All features are accessible from the CLI,
including the secure first-run onboarding flow, search/scan operations,
and export of results in multiple formats.

Examples:

    $ exposure-sentinel setup
    $ exposure-sentinel status
    $ exposure-sentinel test
    $ exposure-sentinel keys
    $ exposure-sentinel domains add example.com
    $ exposure-sentinel domains verify 1
    $ exposure-sentinel search --email alice@example.com --reason TICKET-42
    $ exposure-sentinel scan --reason "Quarterly audit"
    $ exposure-sentinel history
    $ exposure-sentinel export <scan-id> --format pdf --out report.pdf
    $ exposure-sentinel audit --last 20
    $ exposure-sentinel config show
"""
from __future__ import annotations

import asyncio
import getpass
import json
from pathlib import Path
from typing import Optional

import typer
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.prompt import Prompt

from app.cli.helpers import (
    build_audit_table,
    build_domains_table,
    build_records_table,
    build_scans_table,
    confirm_or_abort,
    print_banner,
    print_error,
    print_info,
    print_ok,
    print_warn,
)
from app.cli_config import CliConfig, APP_DIR, CONFIG_PATH
from app.exporters import export_scan

app = typer.Typer(
    help="Exposure Sentinel — authorized exposure monitoring CLI",
    no_args_is_help=True,
    rich_markup_mode="rich",
    pretty_exceptions_show_locals=False,
)

# Sub-app groups
keys_app = typer.Typer(help="DeHashed API key management", no_args_is_help=True)
domains_app = typer.Typer(help="Domain registration & verification", no_args_is_help=True)
emails_app = typer.Typer(help="Authorized investigation emails", no_args_is_help=True)
config_app = typer.Typer(help="View / edit CLI configuration", no_args_is_help=True)
integrations_app = typer.Typer(help="Integration adapters", no_args_is_help=True)

app.add_typer(keys_app, name="keys")
app.add_typer(domains_app, name="domains")
app.add_typer(emails_app, name="emails")
app.add_typer(config_app, name="config")
app.add_typer(integrations_app, name="integrations")


# ============================================================================
# Helpers
# ============================================================================

def _run(coro):
    """Run an async coroutine from sync Typer commands."""
    return asyncio.run(coro)


def _init_standalone():
    """Bootstrap the in-process SQLite + secrets store."""
    from app.standalone import ensure_bootstrap
    _run(ensure_bootstrap())


def _validate_key_with_spinner(client, key: str) -> tuple[bool, str]:
    """Returns (success, error_category)."""
    try:
        client.validate_key()
        return True, ""
    except Exception as e:  # noqa: BLE001
        from app.dehashed.exceptions import DehashedError
        if isinstance(e, DehashedError):
            return False, e.category.value
        return False, "unknown"


# ============================================================================
# Top-level commands
# ============================================================================

@app.callback()
def main_callback():
    """Exposure Sentinel — authorized exposure monitoring."""
    print_banner()


@app.command()
def setup(
    replace: bool = typer.Option(False, "--replace", help="Replace existing key"),
):
    """First-run secure setup wizard. Uses getpass for masked input."""
    from app.security.secrets_store import (
        DEHASHED_KEY_NAME,
        SecretNotFoundError,
        get_secrets_store,
        mask_api_key,
    )
    _init_standalone()
    store = get_secrets_store()

    print_info("Checking for existing DeHashed API key…")
    try:
        existing = store.get_secret(DEHASHED_KEY_NAME)
        if existing and not replace:
            print_warn(f"A key is already configured: {mask_api_key(existing)}")
            confirm_or_abort("Replace it?", default=False)
        elif existing:
            pass  # explicit replace
        else:
            raise SecretNotFoundError(DEHASHED_KEY_NAME)
    except SecretNotFoundError:
        print_info("No DeHashed API key is configured.")

    print_info("The key will be validated with a real authenticated request to DeHashed.")
    print_info("It will never be printed back, logged, or shared with the LLM agent.\n")

    key = getpass.getpass("Enter your DeHashed API key: ")
    if not key or len(key) < 12:
        print_error("Key too short. Aborting.")
        raise typer.Exit(1)

    print_info("Validating DeHashed API credentials…")
    from app.dehashed.client import DehashedClient
    client = DehashedClient(api_key=key)
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        progress.add_task(description="Contacting api.dehashed.com…", total=None)
        success, err = _validate_key_with_spinner(client, key)

    if not success:
        from app.dehashed.exceptions import HUMAN_MESSAGES, DehashedErrorCategory
        msg = HUMAN_MESSAGES.get(DehashedErrorCategory(err), "Validation failed.")
        print_error(f"Connection failed: {msg}")
        print_warn(f"Error category: {err}")
        print_warn("Please verify your DeHashed subscription and enter a valid key.")
        raise typer.Exit(1)

    # Persist to secrets store
    store.put_secret(DEHASHED_KEY_NAME, key)

    # Save DB ref + audit event
    async def _save_ref():
        from app.security.audit import AuditEventType, record_audit
        from app.security.secrets_store import mask_api_key
        from app.security.audit import fingerprint_key
        from app.models.api_key_ref import DehashedApiKeyRef
        from app.standalone import standalone_session
        from datetime import datetime, timezone
        async with standalone_session() as session:
            from sqlalchemy import select
            existing = await session.scalar(select(DehashedApiKeyRef).where(DehashedApiKeyRef.org_id == "default"))
            if existing:
                existing.masked = mask_api_key(key)
                existing.fingerprint = fingerprint_key(key)
                existing.is_active = True
                existing.last_validated_at = datetime.now(timezone.utc)
                existing.last_validation_status = "success"
            else:
                session.add(DehashedApiKeyRef(
                    org_id="default",
                    masked=mask_api_key(key),
                    fingerprint=fingerprint_key(key),
                    created_by_user_id="cli-admin",
                    last_validated_at=datetime.now(timezone.utc),
                    last_validation_status="success",
                    is_active=True,
                ))
            await record_audit(
                session=session,
                event_type=AuditEventType.API_KEY_CREATED,
                org_id="default",
                actor=__import__("app.standalone", fromlist=["make_principal"]).make_principal(),
                outcome="success",
                api_key=key,
                detail="API key validated and stored via CLI setup",
            )
            await session.commit()
    _run(_save_ref())

    print_ok("Connection successful.")
    print_ok("API key stored securely.")
    print_ok("DeHashed monitoring is now enabled.")
    print_info(f"Configured key: [cyan]{mask_api_key(key)}[/cyan]")


@app.command()
def status():
    """Show current configuration status (masked only)."""
    _init_standalone()
    from app.security.secrets_store import (
        DEHASHED_KEY_NAME,
        SecretNotFoundError,
        get_secrets_store,
        mask_api_key,
    )
    from app.models.api_key_ref import DehashedApiKeyRef
    from app.models.domain import VerifiedDomain
    from app.models.scan import Scan
    from sqlalchemy import select, func

    async def _show():
        from app.standalone import standalone_session
        async with standalone_session() as session:
            store = get_secrets_store()
            try:
                key = store.get_secret(DEHASHED_KEY_NAME)
                masked = mask_api_key(key)
                configured = True
            except SecretNotFoundError:
                masked = "—"
                configured = False

            ref = await session.scalar(
                select(DehashedApiKeyRef).where(DehashedApiKeyRef.org_id == "default")
            )
            verified_count = await session.scalar(
                select(func.count(VerifiedDomain.id)).where(
                    VerifiedDomain.org_id == "default",
                    VerifiedDomain.status == "verified",
                )
            )
            scan_count = await session.scalar(
                select(func.count(Scan.id)).where(Scan.org_id == "default")
            )
            last_scan = await session.scalar(
                select(Scan).where(Scan.org_id == "default").order_by(Scan.started_at.desc())
            )

        from rich.table import Table
        from rich.panel import Panel
        from rich.console import Console
        t = Table(show_header=False, box=None, border_style="bright_black")
        t.add_column("Field", style="cyan", no_wrap=True)
        t.add_column("Value")
        t.add_row("API key configured", "[green]yes[/green]" if configured else "[red]no[/red]")
        t.add_row("API key (masked)", masked)
        t.add_row("Active", "[green]yes[/green]" if (ref and ref.is_active) else "[red]no[/red]")
        t.add_row(
            "Last validated",
            ref.last_validated_at.strftime("%Y-%m-%d %H:%M UTC") if ref and ref.last_validated_at else "—",
        )
        t.add_row("Last status", ref.last_validation_status if ref else "—")
        t.add_row("Secrets backend", store.describe().get("backend", "—"))
        t.add_row("Verified domains", str(verified_count or 0))
        t.add_row("Total scans", str(scan_count or 0))
        t.add_row(
            "Last scan",
            (last_scan.started_at.strftime("%Y-%m-%d %H:%M") if last_scan and last_scan.started_at else "—"),
        )
        Console().print(Panel(t, title="Exposure Sentinel — status", border_style="cyan"))
    _run(_show())


@app.command()
def test():
    """Run a real authenticated request to DeHashed."""
    _init_standalone()
    from app.dehashed.client import DehashedClient
    from app.dehashed.exceptions import DehashedError, HUMAN_MESSAGES, DehashedErrorCategory
    from app.security.secrets_store import SecretNotFoundError, get_secrets_store
    from rich.progress import Progress, SpinnerColumn, TextColumn

    try:
        key = get_secrets_store().get_secret("dehashed_api_key")
    except SecretNotFoundError:
        print_error("No API key configured. Run `exposure-sentinel setup` first.")
        raise typer.Exit(1)

    print_info("Validating DeHashed API credentials…")
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
        p.add_task(description="Real authenticated request to api.dehashed.com…", total=None)
        client = DehashedClient(api_key=key)
        try:
            client.validate_key()
        except DehashedError as e:
            print_error(f"Connection failed: {HUMAN_MESSAGES[e.category]}")
            print_warn(f"Error category: {e.category.value}")
            raise typer.Exit(1)

    print_ok("Connection successful.")

    # Update DB ref + audit
    async def _update():
        from datetime import datetime, timezone
        from app.models.api_key_ref import DehashedApiKeyRef
        from app.security.audit import AuditEventType, record_audit
        from app.standalone import standalone_session, make_principal
        from sqlalchemy import select
        async with standalone_session() as session:
            ref = await session.scalar(select(DehashedApiKeyRef).where(DehashedApiKeyRef.org_id == "default"))
            if ref:
                ref.last_validated_at = datetime.now(timezone.utc)
                ref.last_validation_status = "success"
            await record_audit(
                session=session,
                event_type=AuditEventType.API_KEY_TEST_CONNECTION,
                org_id="default",
                actor=make_principal(),
                outcome="success",
                api_key=key,
                detail="CLI test command",
            )
            await session.commit()
    _run(_update())


# ============================================================================
# keys sub-app
# ============================================================================

@keys_app.command("list")
def keys_list():
    """Show API key metadata (masked only)."""
    _init_standalone()
    from app.models.api_key_ref import DehashedApiKeyRef
    from sqlalchemy import select
    from rich.table import Table

    async def _show():
        from app.standalone import standalone_session
        async with standalone_session() as session:
            ref = await session.scalar(
                select(DehashedApiKeyRef).where(DehashedApiKeyRef.org_id == "default")
            )
        if not ref:
            print_warn("No API key configured.")
            return
        t = Table(title="API key", show_header=False, border_style="bright_black")
        t.add_column("Field", style="cyan")
        t.add_column("Value")
        t.add_row("Masked", ref.masked)
        t.add_row("Fingerprint", ref.fingerprint)
        t.add_row("Active", "[green]yes[/green]" if ref.is_active else "[red]no[/red]")
        t.add_row("Created", str(ref.created_at))
        t.add_row("Last validated", str(ref.last_validated_at) if ref.last_validated_at else "—")
        t.add_row("Last status", ref.last_validation_status or "—")
        from rich.console import Console
        Console().print(t)
    _run(_show())


@keys_app.command("test")
def keys_test():
    """Alias for `exposure-sentinel test`."""
    test()


@keys_app.command("remove")
def keys_remove():
    """Remove the API key. Disables all scans immediately."""
    _init_standalone()
    confirm_or_abort("Remove the DeHashed API key? This disables all scans immediately.", default=False)
    from app.security.secrets_store import DEHASHED_KEY_NAME, get_secrets_store

    async def _remove():
        from app.models.api_key_ref import DehashedApiKeyRef
        from app.security.audit import AuditEventType, record_audit
        from app.standalone import standalone_session, make_principal
        from sqlalchemy import select
        get_secrets_store().delete_secret(DEHASHED_KEY_NAME)
        async with standalone_session() as session:
            ref = await session.scalar(select(DehashedApiKeyRef).where(DehashedApiKeyRef.org_id == "default"))
            if ref:
                ref.is_active = False
                ref.last_validation_status = "removed"
            await record_audit(
                session=session,
                event_type=AuditEventType.API_KEY_REMOVED,
                org_id="default",
                actor=make_principal(),
                outcome="success",
                detail="Removed via CLI",
            )
            await session.commit()
    _run(_remove())
    print_ok("API key removed. All DeHashed searches disabled.")


@keys_app.command("replace")
def keys_replace():
    """Replace the current API key."""
    setup(replace=True)


@keys_app.command("add")
def keys_add():
    """Add a new API key (alias for setup)."""
    setup(replace=False)


# ============================================================================
# domains sub-app
# ============================================================================

@domains_app.command("list")
def domains_list():
    """List registered domains."""
    _init_standalone()
    from app.models.domain import VerifiedDomain
    from sqlalchemy import select

    async def _show():
        from app.standalone import standalone_session
        from app.cli.helpers import build_domains_table, console
        async with standalone_session() as session:
            rows = (await session.scalars(
                select(VerifiedDomain).where(VerifiedDomain.org_id == "default")
            )).all()
            data = [
                {
                    "id": r.id, "domain": r.domain, "status": r.status.value,
                    "added_at": r.added_at, "verified_at": r.verified_at,
                }
                for r in rows
            ]
        console.print(build_domains_table(data))
    _run(_show())


@domains_app.command("add")
def domains_add(
    domain: str = typer.Argument(..., help="Domain to register, e.g. example.com"),
):
    """Register a domain and produce a DNS TXT challenge."""
    _init_standalone()
    async def _add():
        from app.services.domain_verification import DomainVerificationService
        from app.standalone import standalone_session, make_principal
        async with standalone_session() as session:
            svc = DomainVerificationService(session)
            try:
                row, ch = await svc.register(
                    org_id="default", domain=domain, user_id="cli-admin",
                )
                await session.commit()
            except Exception as e:  # noqa: BLE001
                print_error(str(e))
                raise typer.Exit(1)
            print_ok(f"Domain {domain} registered (pending verification).")
            print_info("Publish this DNS TXT record:")
            print_info(f"  Name:  [bold]{ch.txt_record_name}[/bold]")
            print_info(f"  Value: [bold]{ch.txt_record_value}[/bold]")
            print_info(f"Then run: [cyan]exposure-sentinel domains verify {row.id}[/cyan]")
    _run(_add())


@domains_app.command("verify")
def domains_verify(
    domain_id: int = typer.Argument(..., help="Domain DB id"),
):
    """Verify a pending domain via DNS TXT challenge."""
    _init_standalone()
    async def _verify():
        from app.services.domain_verification import DomainVerificationService
        from app.standalone import standalone_session
        async with standalone_session() as session:
            svc = DomainVerificationService(session)
            try:
                row, ok = await svc.verify(domain_id)
                await session.commit()
            except Exception as e:  # noqa: BLE001
                print_error(str(e))
                raise typer.Exit(1)
            if ok:
                print_ok(f"Domain {row.domain} verified!")
            else:
                print_warn("TXT record not found. Wait for DNS propagation and retry.")
    _run(_verify())


@domains_app.command("remove")
def domains_remove(
    domain_id: int = typer.Argument(..., help="Domain DB id"),
):
    """Remove a domain from the monitoring scope."""
    _init_standalone()
    confirm_or_abort(f"Remove domain #{domain_id}?", default=False)
    async def _remove():
        from app.services.domain_verification import DomainVerificationService
        from app.standalone import standalone_session
        async with standalone_session() as session:
            svc = DomainVerificationService(session)
            try:
                await svc.remove(org_id="default", domain_id=domain_id)
                await session.commit()
            except Exception as e:  # noqa: BLE001
                print_error(str(e))
                raise typer.Exit(1)
        print_ok(f"Domain #{domain_id} removed.")
    _run(_remove())


# ============================================================================
# emails sub-app
# ============================================================================

@emails_app.command("list")
def emails_list():
    """List authorized investigation emails."""
    _init_standalone()
    from app.models.domain import AuthorizedEmail
    from sqlalchemy import select
    from rich.table import Table

    async def _show():
        from app.standalone import standalone_session
        async with standalone_session() as session:
            rows = (await session.scalars(
                select(AuthorizedEmail).where(AuthorizedEmail.org_id == "default")
            )).all()
        t = Table(title="Authorized emails", border_style="bright_black")
        t.add_column("Email", style="cyan")
        t.add_column("Reason")
        t.add_column("Added")
        for r in rows:
            t.add_row(r.email, r.investigation_reason, str(r.added_at)[:19])
        from rich.console import Console
        Console().print(t)
    _run(_show())


@emails_app.command("add")
def emails_add(
    email: str = typer.Argument(..., help="Email to authorize"),
    reason: str = typer.Option(..., "--reason", "-r", help="Investigation reason / ticket #"),
):
    """Add an email to the authorized investigation list."""
    _init_standalone()
    async def _add():
        from app.models.domain import AuthorizedEmail
        from app.standalone import standalone_session
        async with standalone_session() as session:
            row = AuthorizedEmail(
                org_id="default",
                email=email.lower(),
                added_by_user_id="cli-admin",
                investigation_reason=reason,
            )
            session.add(row)
            try:
                await session.commit()
            except Exception:  # noqa: BLE001
                await session.rollback()
                print_error("Email already authorized.")
                raise typer.Exit(1)
        print_ok(f"Authorized email: {email}")
    _run(_add())


@emails_app.command("remove")
def emails_remove(
    email: str = typer.Argument(..., help="Email to remove"),
):
    """Remove an email from the authorized list."""
    _init_standalone()
    async def _remove():
        from app.models.domain import AuthorizedEmail
        from app.standalone import standalone_session
        from sqlalchemy import delete
        async with standalone_session() as session:
            await session.execute(
                delete(AuthorizedEmail).where(
                    AuthorizedEmail.org_id == "default",
                    AuthorizedEmail.email == email.lower(),
                )
            )
            await session.commit()
        print_ok(f"Removed email: {email}")
    _run(_remove())


# ============================================================================
# search & scan commands
# ============================================================================

@app.command()
def search(
    domain: Optional[str] = typer.Option(None, "--domain", "-d", help="Search a verified domain"),
    email: Optional[str] = typer.Option(None, "--email", "-e", help="Search an authorized email"),
    reason: str = typer.Option(..., "--reason", "-r", help="Investigation reason / ticket # (mandatory)"),
    size: int = typer.Option(100, "--size", "-n", help="Max results per query"),
    export_format: Optional[str] = typer.Option(
        None, "--export", "-x",
        help="Export format: json|csv|html|pdf|xlsx|markdown|sarif",
    ),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Output file path"),
):
    """Search exposure records for an authorized domain or email."""
    if not domain and not email:
        print_error("Provide --domain or --email.")
        raise typer.Exit(1)
    _init_standalone()
    from app.dehashed.connector import DehashedConnector
    from app.security.secrets_store import DEHASHED_KEY_NAME, SecretNotFoundError, get_secrets_store

    try:
        get_secrets_store().get_secret(DEHASHED_KEY_NAME)
    except SecretNotFoundError:
        print_error("No API key configured. Run `exposure-sentinel setup` first.")
        raise typer.Exit(1)

    async def _search():
        from app.models.domain import AuthorizedEmail, DomainStatus, VerifiedDomain
        from app.standalone import standalone_session
        from sqlalchemy import select
        async with standalone_session() as session:
            domains_q = (await session.scalars(
                select(VerifiedDomain).where(
                    VerifiedDomain.org_id == "default",
                    VerifiedDomain.status == DomainStatus.VERIFIED,
                )
            )).all()
            verified_domains = {d.domain.lower() for d in domains_q}
            emails_q = (await session.scalars(
                select(AuthorizedEmail.email).where(AuthorizedEmail.org_id == "default")
            )).all()
            authorized_emails = {e.lower() for e in emails_q}

        connector = DehashedConnector()
        if domain:
            if domain.lower() not in verified_domains:
                print_error(
                    f"Domain '{domain}' is not in your verified scope. "
                    "Run `exposure-sentinel domains add` first."
                )
                raise typer.Exit(1)
            records = connector.search_domain(domain.lower(), verified_domains, authorized_emails, size=size)
        else:
            if email.lower() not in authorized_emails:
                print_error(
                    f"Email '{email}' is not on your authorized investigation list. "
                    "Run `exposure-sentinel emails add` first."
                )
                raise typer.Exit(1)
            records = connector.search_email(email.lower(), authorized_emails, size=size)

        from app.cli.helpers import build_records_table, console
        console.print(build_records_table(records, title=f"Search results ({len(records)} records)"))

        if export_format and out:
            from app.security.secrets_store import mask_api_key
            masked_key = connector.masked_key() or "—"
            export_scan(
                scan={
                    "id": f"search-{domain or email}",
                    "status": "succeeded",
                    "records_found": len(records),
                    "new_records": 0,
                    "started_at": None,
                    "finished_at": None,
                },
                records=records,
                incidents=[],
                fmt=export_format,
                output_path=out,
                org_name="default",
                masked_key=masked_key,
            )
            print_ok(f"Exported to {out}")
    _run(_search())


@app.command()
def scan(
    reason: str = typer.Option(..., "--reason", "-r", help="Investigation reason / ticket # (mandatory)"),
    domain: Optional[str] = typer.Option(None, "--domain", "-d", help="Restrict to a verified domain"),
):
    """Run an exposure scan against the verified scope."""
    _init_standalone()
    from app.security.secrets_store import DEHASHED_KEY_NAME, SecretNotFoundError, get_secrets_store

    try:
        get_secrets_store().get_secret(DEHASHED_KEY_NAME)
    except SecretNotFoundError:
        print_error("No API key configured. Run `exposure-sentinel setup` first.")
        raise typer.Exit(1)

    async def _run_scan():
        from app.services.exposure_scanner import ExposureScanner
        from app.standalone import standalone_session, make_principal
        from rich.progress import Progress, SpinnerColumn, TextColumn
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as p:
            task = p.add_task(description="Running exposure scan…", total=None)
            async with standalone_session() as session:
                scanner = ExposureScanner(session)
                try:
                    result = await scanner.run(
                        org_id="default",
                        user_id="cli-admin",
                        investigation_reason=reason,
                        scope_override=[domain] if domain else None,
                    )
                except Exception as e:  # noqa: BLE001
                    print_error(f"Scan failed: {e}")
                    raise typer.Exit(1)
        print_ok(f"Scan {result.id} completed.")
        print_info(f"  Records found: [bold]{result.records_found}[/bold]")
        print_info(f"  New records:   [bold]{result.new_records}[/bold]")
        print_info(f"  Status:        [bold]{result.status.value}[/bold]")
        print_info(f"  Run [cyan]exposure-sentinel export {result.id} --format pdf --out report.pdf[/cyan] to export.")
    _run(_run_scan())


# ============================================================================
# history, records, incidents, audit
# ============================================================================

@app.command()
def history(
    limit: int = typer.Option(20, "--limit", "-n", help="Number of scans to show"),
):
    """Show scan history."""
    _init_standalone()
    from app.models.scan import Scan
    from sqlalchemy import select

    async def _show():
        from app.standalone import standalone_session
        from app.cli.helpers import build_scans_table, console
        async with standalone_session() as session:
            rows = (await session.scalars(
                select(Scan).where(Scan.org_id == "default").order_by(Scan.started_at.desc()).limit(limit)
            )).all()
            data = [
                {
                    "id": r.id, "status": r.status.value,
                    "records_found": r.records_found, "new_records": r.new_records,
                    "started_at": r.started_at, "finished_at": r.finished_at,
                }
                for r in rows
            ]
        if not data:
            print_warn("No scans yet.")
            return
        console.print(build_scans_table(data))
    _run(_show())


@app.command()
def records(
    scan_id: str = typer.Argument(..., help="Scan ID"),
    limit: int = typer.Option(100, "--limit", "-n"),
    severity: Optional[str] = typer.Option(None, "--severity", "-s", help="Filter: critical|high|medium|low|info"),
):
    """List exposure records from a specific scan."""
    _init_standalone()
    from app.models.scan import ExposureRecord
    from sqlalchemy import select

    async def _show():
        from app.standalone import standalone_session
        from app.cli.helpers import build_records_table, console
        async with standalone_session() as session:
            q = select(ExposureRecord).where(ExposureRecord.scan_id == scan_id)
            if severity:
                from app.models.scan import Severity
                q = q.where(ExposureRecord.severity == Severity(severity.lower()))
            q = q.order_by(ExposureRecord.severity_score.desc()).limit(limit)
            rows = (await session.scalars(q)).all()
            data = [
                {
                    "email": r.email, "username": r.username, "domain": r.domain,
                    "source_name": r.source_name, "has_password": r.has_password,
                    "has_password_hash": r.has_password_hash,
                    "password_masked": r.password_masked,
                    "severity": r.severity.value, "severity_score": r.severity_score,
                    "is_new": r.is_new, "account_active": r.account_active,
                    "mfa_enabled": r.mfa_enabled, "is_privileged": r.is_privileged,
                }
                for r in rows
            ]
        if not data:
            print_warn("No records found.")
            return
        console.print(build_records_table(data, title=f"Records — scan {scan_id[:8]}"))
    _run(_show())


@app.command()
def incidents(
    scan_id: Optional[str] = typer.Argument(None, help="Optional scan ID to filter"),
):
    """List incidents."""
    _init_standalone()
    from app.models.scan import Incident
    from sqlalchemy import select
    from rich.table import Table

    async def _show():
        from app.standalone import standalone_session
        async with standalone_session() as session:
            q = select(Incident).where(Incident.org_id == "default")
            if scan_id:
                q = q.where(Incident.scan_id == scan_id)
            q = q.order_by(Incident.created_at.desc())
            rows = (await session.scalars(q)).all()
        if not rows:
            print_warn("No incidents.")
            return
        for inc in rows:
            print_info(f"[bold]{inc.title}[/bold]  ·  [red]{inc.severity.value}[/red]")
            print_info(f"  {inc.summary}")
            try:
                recs = json.loads(inc.recommendations or "[]")
                for r in recs:
                    print_info(f"  • {r}")
            except Exception:  # noqa: BLE001
                pass
            from rich.console import Console
            Console().print()
    _run(_show())


@app.command()
def audit(
    last: int = typer.Option(20, "--last", "-n", help="Number of events"),
    event_type: Optional[str] = typer.Option(None, "--type", "-t", help="Filter by event type"),
):
    """View the immutable audit log."""
    _init_standalone()
    from app.security.audit import AuditEvent
    from sqlalchemy import select

    async def _show():
        from app.standalone import standalone_session
        from app.cli.helpers import build_audit_table, console
        async with standalone_session() as session:
            q = select(AuditEvent).where(AuditEvent.org_id == "default")
            if event_type:
                q = q.where(AuditEvent.event_type == event_type)
            q = q.order_by(AuditEvent.ts.desc()).limit(last)
            rows = (await session.scalars(q)).all()
            data = [
                {
                    "ts": r.ts, "event_type": r.event_type.value,
                    "actor_email": r.actor_email, "outcome": r.outcome,
                    "api_key_masked": r.api_key_masked, "detail": r.detail,
                }
                for r in rows
            ]
        if not data:
            print_warn("No audit events.")
            return
        console.print(build_audit_table(data))
    _run(_show())


# ============================================================================
# export
# ============================================================================

@app.command()
def export(
    scan_id: str = typer.Argument(..., help="Scan ID to export"),
    fmt: str = typer.Option("pdf", "--format", "-f", help="Format: json|csv|html|pdf|xlsx|markdown|sarif"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Output path (default: ./<scan-id>.<ext>)"),
):
    """Export a scan's results + incidents to a file."""
    _init_standalone()
    if fmt not in {"json", "csv", "html", "pdf", "xlsx", "markdown", "md", "sarif"}:
        print_error(f"Unsupported format: {fmt}")
        raise typer.Exit(1)

    if out is None:
        ext = "md" if fmt == "markdown" else fmt
        out = Path(f"{scan_id[:8]}.{ext}")

    async def _export():
        from app.models.scan import ExposureRecord, Incident, Scan
        from app.security.secrets_store import mask_api_key, SecretNotFoundError, get_secrets_store
        from app.standalone import standalone_session
        from sqlalchemy import select
        async with standalone_session() as session:
            scan = await session.get(Scan, scan_id)
            if not scan or scan.org_id != "default":
                print_error("Scan not found.")
                raise typer.Exit(1)
            records = (await session.scalars(
                select(ExposureRecord).where(ExposureRecord.scan_id == scan_id)
                .order_by(ExposureRecord.severity_score.desc())
            )).all()
            incidents = (await session.scalars(
                select(Incident).where(Incident.scan_id == scan_id)
            )).all()
            try:
                masked = mask_api_key(get_secrets_store().get_secret("dehashed_api_key"))
            except SecretNotFoundError:
                masked = "—"
            scan_dict = {
                "id": scan.id, "status": scan.status.value,
                "records_found": scan.records_found, "new_records": scan.new_records,
                "started_at": str(scan.started_at) if scan.started_at else None,
                "finished_at": str(scan.finished_at) if scan.finished_at else None,
                "investigation_reason": scan.investigation_reason,
                "scope": scan.scope,
            }
            records_list = [
                {
                    "email": r.email, "username": r.username, "domain": r.domain,
                    "source_name": r.source_name, "data_well_id": r.data_well_id,
                    "has_password": r.has_password, "has_password_hash": r.has_password_hash,
                    "password_masked": r.password_masked,
                    "severity": r.severity.value, "severity_score": r.severity_score,
                    "is_new": r.is_new, "account_active": r.account_active,
                    "mfa_enabled": r.mfa_enabled, "is_privileged": r.is_privileged,
                    "breach_date": str(r.breach_date) if r.breach_date else None,
                    "discovered_at": str(r.discovered_at) if r.discovered_at else None,
                }
                for r in records
            ]
            incidents_list = []
            for inc in incidents:
                try:
                    recs = json.loads(inc.recommendations or "[]")
                except Exception:  # noqa: BLE001
                    recs = []
                incidents_list.append({
                    "id": inc.id, "title": inc.title, "summary": inc.summary,
                    "severity": inc.severity.value, "recommendations": recs,
                    "created_at": str(inc.created_at),
                })
        try:
            export_scan(
                scan=scan_dict, records=records_list, incidents=incidents_list,
                fmt=fmt, output_path=out, org_name="default", masked_key=masked,
            )
            print_ok(f"Exported scan {scan_id[:8]} → {out}")
        except Exception as e:  # noqa: BLE001
            print_error(f"Export failed: {e}")
            raise typer.Exit(1)
    _run(_export())


# ============================================================================
# config sub-app
# ============================================================================

@config_app.command("show")
def config_show():
    """Show current CLI configuration."""
    cfg = CliConfig.load()
    from rich.table import Table
    from rich.console import Console
    t = Table(title="CLI configuration", show_header=False, border_style="bright_black")
    t.add_column("Field", style="cyan")
    t.add_column("Value")
    t.add_row("Mode", cfg.mode)
    t.add_row("Config path", str(CONFIG_PATH))
    t.add_row("App dir", str(APP_DIR))
    t.add_row("Server URL", cfg.server_url)
    t.add_row("Org ID", cfg.org_id)
    t.add_row("User ID", cfg.user_id)
    t.add_row("User email", cfg.user_email)
    t.add_row("Roles", ", ".join(cfg.user_roles))
    Console().print(t)


@config_app.command("set")
def config_set(
    key: str = typer.Argument(..., help="Config key (mode|server_url|org_id)"),
    value: str = typer.Argument(..., help="New value"),
):
    """Set a configuration value."""
    cfg = CliConfig.load()
    if key == "mode":
        if value not in ("standalone", "server", "embedded"):
            print_error("mode must be: standalone | server | embedded")
            raise typer.Exit(1)
        cfg.mode = value  # type: ignore[assignment]
    elif key == "server_url":
        cfg.server_url = value
    elif key == "org_id":
        cfg.org_id = value
    elif key == "user_email":
        cfg.user_email = value
    else:
        print_error(f"Unknown key: {key}")
        raise typer.Exit(1)
    cfg.save()
    print_ok(f"{key} = {value}")


# ============================================================================
# integrations sub-app
# ============================================================================

@integrations_app.command("list")
def integrations_list():
    """List configured integration adapters."""
    from app.integrations import ADAPTERS
    from app.config import get_settings
    from rich.table import Table
    from rich.console import Console

    settings = get_settings()
    enabled_map = {
        "slack": bool(settings.slack_webhook_url),
        "teams": bool(settings.teams_webhook_url),
        "jira": bool(settings.jira_base_url and settings.jira_api_token_ref),
        "servicenow": bool(settings.servicenow_base_url and settings.servicenow_api_token_ref),
        "splunk": bool(settings.splunk_hec_url and settings.splunk_hec_token_ref),
        "sentinel": bool(settings.sentinel_workspace_id and settings.sentinel_shared_key_ref),
    }
    t = Table(title="Integrations", border_style="bright_black")
    t.add_column("Adapter")
    t.add_column("Status")
    for a in ADAPTERS:
        enabled = enabled_map.get(a.name, False)
        status = "[green]configured[/green]" if enabled else "[dim]disabled[/dim]"
        t.add_row(a.name, status)
    Console().print(t)


@integrations_app.command("test")
def integrations_test():
    """Send a test alert to all configured integrations."""
    import asyncio
    from app.integrations import Alert, send_alert

    async def _send():
        results = await send_alert(Alert(
            title="[TEST] Exposure Sentinel integration test",
            severity="info",
            summary="This is a synthetic alert to verify integration delivery.",
        ))
        return results
    results = asyncio.run(_send())
    for name, ok in results.items():
        if ok:
            print_ok(f"{name}: delivered")
        else:
            print_warn(f"{name}: not delivered (disabled or error)")


# ============================================================================
# server & version
# ============================================================================

@app.command()
def server(
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
    reload: bool = typer.Option(False, "--reload"),
):
    """Run the optional FastAPI server (local UI / API)."""
    _init_standalone()
    print_info(f"Starting API server at http://{host}:{port}")
    print_info("Open /api/docs for Swagger UI.")
    import uvicorn
    uvicorn.run("app.main:app", host=host, port=port, reload=reload)


@app.command()
def version():
    """Show version information."""
    from rich.panel import Panel
    from rich.console import Console
    Console().print(Panel.fit(
        "[bold cyan]Exposure Sentinel[/bold cyan] v1.0.0\n"
        "[dim]Python 3.12 · FastAPI · SQLAlchemy 2 · Pydantic v2[/dim]\n"
        "[dim]https://github.com/rksharma-owg/Exposure_Sentinel[/dim]",
        border_style="cyan",
    ))


if __name__ == "__main__":
    app()
