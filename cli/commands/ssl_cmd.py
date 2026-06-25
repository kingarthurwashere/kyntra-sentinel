"""
Kyntra Sentinel - SSL/TLS Audit Command
"""

from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console

from cli.core.engine import ScanResult, print_banner, print_summary, print_findings
from cli.scanners.ssl_scanner import scan_ssl
from cli.reports.html_report import generate_html_report
from cli.database.db import save_scan

console = Console()


def ssl_command(
    host: str = typer.Argument(..., help="Hostname to audit (e.g. example.com)"),
    port: int = typer.Option(443, "--port", "-p", help="Port to check"),
    output: Path = typer.Option(Path("reports"), "--output", "-o"),
    no_report: bool = typer.Option(False, "--no-report"),
):
    """Audit SSL/TLS configuration for a hostname."""
    print_banner()
    console.print(f"[bold]SSL/TLS Audit:[/bold] [cyan]{host}:{port}[/cyan]\n")

    result = ScanResult(
        target=f"{host}:{port}",
        scan_type="SSL/TLS Audit",
        started_at=datetime.now(),
        framework="N/A",
        categories_tested=["SSL/TLS"],
    )

    with console.status("[cyan]Auditing SSL/TLS configuration..."):
        result.findings = scan_ssl(host, port)

    result.completed_at = datetime.now()

    print_summary(result)
    print_findings(result)

    scan_id = save_scan(result)

    if not no_report:
        report_path = generate_html_report(result, output)
        console.print(f"\n[bold green]Report:[/bold green] {report_path}")

    console.print(f"\n[dim]Scan ID: {scan_id}[/dim]\n")
