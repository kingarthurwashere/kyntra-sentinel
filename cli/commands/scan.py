"""
Kyntra Sentinel - Main Scan Command
"""

import time
from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
from rich import box

from cli.core.engine import (
    CoreScanner, ScanResult, print_banner, print_summary, print_findings
)
from cli.scanners.headers import scan_headers
from cli.scanners.ssl_scanner import scan_ssl
from cli.scanners.cookies import scan_cookies
from cli.scanners.paths import scan_paths
from cli.scanners.injection import scan_auth_and_injection
from cli.reports.html_report import generate_html_report
from cli.database.db import save_scan

console = Console()


def scan_command(
    target: str = typer.Argument(..., help="Target URL (e.g. https://example.com)"),
    output: Path = typer.Option(Path("reports"), "--output", "-o", help="Output directory for reports"),
    timeout: int = typer.Option(10, "--timeout", "-t", help="Request timeout in seconds"),
    no_report: bool = typer.Option(False, "--no-report", help="Skip saving report"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Verbose output"),
):
    """Scan a web application for vulnerabilities."""

    # Normalise target URL
    if not target.startswith("http"):
        target = f"https://{target}"

    print_banner()
    console.print(f"[bold]Target:[/bold] [cyan]{target}[/cyan]")
    console.print(f"[dim]Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}[/dim]")
    console.print()

    scanner = CoreScanner(target, timeout=timeout, verbose=verbose)
    result = ScanResult(
        target=target,
        scan_type="Full Web Scan",
        started_at=datetime.now(),
    )

    # ── Reachability check ─────────────────────────────────────────────────
    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console, transient=True) as p:
        t = p.add_task("[cyan]Checking target reachability...", total=None)
        resp = scanner.get()
        p.remove_task(t)

    if not resp:
        console.print("[bold red]✗ Target is not reachable. Aborting scan.[/bold red]")
        raise typer.Exit(1)

    console.print("[bold green]✔[/bold green] Target reachable")

    # ── Framework & server detection ───────────────────────────────────────
    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console, transient=True) as p:
        t = p.add_task("[cyan]Detecting framework...", total=None)
        result.framework = scanner.detect_framework(resp)
        p.remove_task(t)

    console.print(f"[bold green]✔[/bold green] Framework: [bold]{result.framework}[/bold]")

    with Progress(SpinnerColumn(), TextColumn("{task.description}"), console=console, transient=True) as p:
        t = p.add_task("[cyan]Detecting web server...", total=None)
        result.server = scanner.detect_server(resp)
        result.ip_address = scanner.resolve_ip()
        p.remove_task(t)

    console.print(f"[bold green]✔[/bold green] Server: [bold]{result.server}[/bold]")
    if result.ip_address:
        console.print(f"[bold green]✔[/bold green] IP Address: [bold]{result.ip_address}[/bold]")

    console.print()
    console.print("[bold]Running security tests...[/bold]")
    console.print()

    SCAN_MODULES = [
        ("Security Headers",   lambda: scan_headers(scanner)),
        ("SSL/TLS",            lambda: scan_ssl(scanner.hostname)),
        ("Cookie Security",    lambda: scan_cookies(resp)),
        ("Sensitive Paths",    lambda: scan_paths(scanner)),
        ("Auth & Injection",   lambda: scan_auth_and_injection(scanner)),
    ]

    for label, fn in SCAN_MODULES:
        with Progress(SpinnerColumn(), TextColumn(f"  [cyan]Scanning: {label}[/cyan]"), console=console, transient=True) as p:
            t = p.add_task("", total=None)
            try:
                findings = fn()
            except Exception as e:
                findings = []
                if verbose:
                    console.print(f"  [dim red]Error in {label}: {e}[/dim red]")
            result.findings.extend(findings)
            result.categories_tested.append(label)
            p.remove_task(t)

        # Print inline check result
        cat_findings = [f for f in findings if f.severity.value in ("CRITICAL", "HIGH")]
        if cat_findings:
            console.print(f"  [red]✗[/red] {label} [dim]— {len(cat_findings)} critical/high issue(s)[/dim]")
        else:
            console.print(f"  [green]✓[/green] {label}")

    result.completed_at = datetime.now()
    scanner.close()

    # ── Print summary ──────────────────────────────────────────────────────
    console.print()
    console.rule("[bold]" + "─" * 40 + "[/bold]")
    print_summary(result)

    # ── Detailed findings ──────────────────────────────────────────────────
    print_findings(result)

    # ── Save to DB ─────────────────────────────────────────────────────────
    scan_id = save_scan(result)

    # ── Generate report ────────────────────────────────────────────────────
    if not no_report:
        report_path = generate_html_report(result, output)
        console.print()
        console.print(Panel(
            Text.assemble(
                ("Report saved:\n", "dim"),
                (f"  {report_path}", "bold green"),
            ),
            title="[bold cyan]Reports[/bold cyan]",
            box=box.ROUNDED,
            border_style="green",
        ))

    console.print()
    duration = (result.completed_at - result.started_at).total_seconds()
    console.print(f"[dim]Scan completed in {duration:.1f}s  ·  Scan ID: {scan_id}[/dim]")
    console.print()
