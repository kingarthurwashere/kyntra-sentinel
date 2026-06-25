"""
Kyntra Sentinel - History Command
"""

import typer
from rich.console import Console
from rich.table import Table
from rich import box

from cli.database.db import get_history, get_scan

console = Console()


def history_command(
    limit: int = typer.Option(20, "--limit", "-n", help="Number of scans to show"),
    scan_id: int = typer.Option(None, "--id", help="Show details for a specific scan ID"),
):
    """View scan history."""
    if scan_id:
        scan = get_scan(scan_id)
        if not scan:
            console.print(f"[red]Scan ID {scan_id} not found.[/red]")
            raise typer.Exit(1)
        console.print(f"\n[bold]Scan #{scan_id}[/bold]")
        console.print(f"Target:   [cyan]{scan['target']}[/cyan]")
        console.print(f"Type:     {scan['scan_type']}")
        console.print(f"Started:  {scan['started_at']}")
        console.print(f"Risk:     [{'red' if scan['risk_score'] >= 70 else 'yellow'}]{scan['risk_score']}/100[/]")
        console.print(f"Critical: [red]{scan['critical']}[/red]  High: [yellow]{scan['high']}[/yellow]  Medium: {scan['medium']}  Low: {scan['low']}")
        console.print()
        for f in scan["findings"]:
            sev_color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim"}.get(f["severity"], "white")
            console.print(f"  [{sev_color}][{f['severity']}][/{sev_color}] {f['title']}")
        return

    rows = get_history(limit)
    if not rows:
        console.print("[dim]No scan history found. Run 'kyntra scan <url>' to get started.[/dim]")
        return

    table = Table(
        title="Scan History",
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("ID", style="dim", width=6)
    table.add_column("Target", style="cyan", max_width=40)
    table.add_column("Type", width=20)
    table.add_column("Date", width=20)
    table.add_column("Risk", justify="center", width=8)
    table.add_column("C/H/M/L", justify="center", width=12)

    for row in rows:
        risk = row["risk_score"]
        risk_color = "red" if risk >= 70 else "yellow" if risk >= 30 else "green"
        table.add_row(
            str(row["id"]),
            row["target"][:40],
            row["scan_type"],
            row["started_at"][:16],
            f"[{risk_color}]{risk}[/{risk_color}]",
            f"[red]{row['critical']}[/red]/[orange3]{row['high']}[/orange3]/{row['medium']}/{row['low']}",
        )

    console.print()
    console.print(table)
    console.print(f"\n[dim]Use --id <scan_id> for full finding details.[/dim]\n")
