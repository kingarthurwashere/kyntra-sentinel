"""
Kyntra Sentinel - Report Command
"""

import os
from pathlib import Path

import typer
from rich.console import Console

from cli.database.db import get_latest_scan, get_scan
from cli.reports.html_report import generate_html_report
from cli.core.engine import ScanResult, Finding, Severity
from datetime import datetime
import json

console = Console()


def report_command(
    scan_ref: str = typer.Argument("latest", help="'latest' or a scan ID"),
    output: Path = typer.Option(Path("reports"), "--output", "-o"),
    fmt: str = typer.Option("html", "--format", "-f", help="Report format: html"),
):
    """Generate or view scan reports."""
    if scan_ref == "latest":
        scan = get_latest_scan()
    else:
        try:
            scan = get_scan(int(scan_ref))
        except ValueError:
            console.print("[red]Invalid scan reference. Use 'latest' or a numeric ID.[/red]")
            raise typer.Exit(1)

    if not scan:
        console.print("[dim]No scans found. Run 'kyntra scan <url>' first.[/dim]")
        raise typer.Exit(1)

    # Reconstruct ScanResult from DB
    result = ScanResult(
        target=scan["target"],
        scan_type=scan["scan_type"],
        started_at=datetime.fromisoformat(scan["started_at"]),
        completed_at=datetime.fromisoformat(scan["completed_at"]) if scan["completed_at"] else None,
        framework=scan.get("framework", "Unknown"),
        server=scan.get("server", "Unknown"),
        ip_address=scan.get("ip_address", ""),
    )

    for f in scan["findings"]:
        result.findings.append(Finding(
            title=f["title"],
            severity=Severity(f["severity"]),
            description=f["description"],
            recommendation=f["recommendation"],
            category=f["category"],
            evidence=f.get("evidence", ""),
            cve=f.get("cve", ""),
        ))

    report_path = generate_html_report(result, output)
    console.print(f"\n[bold green]Report generated:[/bold green] {report_path}\n")

    # Try to open in browser
    try:
        import webbrowser
        webbrowser.open(f"file://{Path(report_path).absolute()}")
    except Exception:
        pass
