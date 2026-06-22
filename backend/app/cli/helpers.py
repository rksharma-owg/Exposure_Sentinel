"""Shared CLI helpers: rich console, common patterns, error display."""
from __future__ import annotations

from typing import Any, Optional

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

console = Console()


def print_banner() -> None:
    console.print(
        Panel.fit(
            "[bold cyan]Exposure Sentinel[/bold cyan]\n"
            "[dim]Authorized organizational exposure monitoring · v1.0.0[/dim]",
            border_style="cyan",
        )
    )


def print_error(msg: str) -> None:
    console.print(f"[bold red]✗[/bold red] {msg}")


def print_ok(msg: str) -> None:
    console.print(f"[bold green]✓[/bold green] {msg}")


def print_warn(msg: str) -> None:
    console.print(f"[bold yellow]![/bold yellow] {msg}")


def print_info(msg: str) -> None:
    console.print(f"[bold blue]ℹ[/bold blue] {msg}")


def confirm_or_abort(msg: str, default: bool = False) -> None:
    if not Confirm.ask(msg, default=default):
        console.print("[dim]Aborted.[/dim]")
        raise SystemExit(0)


SEVERITY_STYLES = {
    "critical": "bold white on red",
    "high": "bold white on #dc2626",
    "medium": "bold black on #f59e0b",
    "low": "bold white on #16a34a",
    "info": "bold white on #6b7280",
}


def severity_badge(sev: str) -> str:
    return f"[{SEVERITY_STYLES.get(sev.lower(), 'bold')}] {sev.upper()} [/{SEVERITY_STYLES.get(sev.lower(), 'bold')}]"


def build_records_table(records: list[dict], title: str = "Exposure records") -> Table:
    table = Table(title=title, show_lines=False, border_style="bright_black")
    table.add_column("Email", style="cyan", no_wrap=True)
    table.add_column("Source", style="white")
    table.add_column("PW", justify="center")
    table.add_column("Hash", style="dim")
    table.add_column("Severity")
    table.add_column("Score", justify="right")
    table.add_column("New", justify="center")
    table.add_column("Priv", justify="center")
    table.add_column("MFA", justify="center")
    for r in records:
        sev = (r.get("severity") or "info").lower()
        table.add_row(
            r.get("email", ""),
            r.get("source_name", ""),
            "✓" if r.get("has_password") else "",
            r.get("password_masked") or "—",
            severity_badge(sev),
            str(r.get("severity_score", 0)),
            "[green]NEW[/green]" if r.get("is_new") else "",
            "✓" if r.get("is_privileged") else "—",
            "✓" if r.get("mfa_enabled") else ("✗" if r.get("mfa_enabled") is False else "—"),
        )
    return table


def build_scans_table(scans: list[dict]) -> Table:
    table = Table(title="Scans", border_style="bright_black")
    table.add_column("ID", style="cyan")
    table.add_column("Status")
    table.add_column("Records", justify="right")
    table.add_column("New", justify="right")
    table.add_column("Started")
    for s in scans:
        status_str = s.get("status", "")
        if status_str == "succeeded":
            status_color = "green"
        elif status_str == "failed":
            status_color = "red"
        elif status_str == "running":
            status_color = "yellow"
        else:
            status_color = "white"
        table.add_row(
            s.get("id", "")[:8],
            f"[{status_color}]{status_str}[/{status_color}]",
            str(s.get("records_found", 0)),
            str(s.get("new_records", 0)),
            str(s.get("started_at", ""))[:19],
        )
    return table


def build_domains_table(domains: list[dict]) -> Table:
    table = Table(title="Domains", border_style="bright_black")
    table.add_column("ID", justify="right")
    table.add_column("Domain", style="cyan")
    table.add_column("Status")
    table.add_column("Added")
    table.add_column("Verified")
    for d in domains:
        status = d.get("status", "")
        if status == "verified":
            status_color = "green"
        elif status == "pending":
            status_color = "yellow"
        else:
            status_color = "red"
        table.add_row(
            str(d.get("id", "")),
            d.get("domain", ""),
            f"[{status_color}]{status}[/{status_color}]",
            str(d.get("added_at", ""))[:19],
            str(d.get("verified_at", ""))[:19] if d.get("verified_at") else "—",
        )
    return table


def build_audit_table(events: list[dict]) -> Table:
    table = Table(title="Audit log", border_style="bright_black")
    table.add_column("Time", style="dim")
    table.add_column("Event", style="cyan")
    table.add_column("Actor")
    table.add_column("Outcome")
    table.add_column("Key (masked)", style="dim")
    table.add_column("Detail")
    for e in events:
        outcome = e.get("outcome", "")
        outcome_color = "green" if outcome == "success" else ("red" if outcome == "failure" else "yellow")
        table.add_row(
            str(e.get("ts", ""))[:19],
            e.get("event_type", ""),
            e.get("actor_email", ""),
            f"[{outcome_color}]{outcome}[/{outcome_color}]",
            e.get("api_key_masked") or "—",
            (e.get("detail") or "")[:60],
        )
    return table
