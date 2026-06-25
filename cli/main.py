#!/usr/bin/env python3
"""
Kyntra Sentinel - Web & Mobile Security Scanner
Kyntra Technologies | Harare, Zimbabwe
"""

import typer
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich import box

from cli.commands.scan import scan_command
from cli.commands.ssl_cmd import ssl_command
from cli.commands.api_cmd import api_command
from cli.commands.django_cmd import django_command
from cli.commands.nextjs_cmd import nextjs_command
from cli.commands.report_cmd import report_command
from cli.commands.history_cmd import history_command
from cli.commands.update_cmd import update_command
from cli.commands.plugins_cmd import plugins_command

app = typer.Typer(
    name="kyntra",
    help="Kyntra Sentinel — Web & Mobile Security Scanner by Kyntra Technologies",
    add_completion=False,
    rich_markup_mode="rich",
    no_args_is_help=True,
)

console = Console()


def version_callback(value: bool):
    if value:
        console.print(Panel(
            Text.assemble(
                ("  Kyntra Sentinel", "bold cyan"),
                ("  v1.0.0\n", "bold white"),
                ("  Kyntra Technologies · Harare, Zimbabwe\n", "dim"),
                ("  Web & Mobile Security Scanner", "italic green"),
            ),
            box=box.DOUBLE,
            border_style="cyan",
            padding=(0, 2),
        ))
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(None, "--version", "-v", callback=version_callback, is_eager=True, help="Show version"),
):
    pass


app.command("scan", help="[bold green]Scan a web application for vulnerabilities[/bold green]")(scan_command)
app.command("ssl", help="[bold yellow]Audit SSL/TLS configuration[/bold yellow]")(ssl_command)
app.command("api", help="[bold blue]Scan a REST API for security issues[/bold blue]")(api_command)
app.command("django", help="[bold magenta]Scan a Django application[/bold magenta]")(django_command)
app.command("nextjs", help="[bold cyan]Scan a Next.js application[/bold cyan]")(nextjs_command)
app.command("report", help="[bold white]Generate or view scan reports[/bold white]")(report_command)
app.command("history", help="[dim]View scan history[/dim]")(history_command)
app.command("update", help="[dim]Update vulnerability signatures[/dim]")(update_command)
app.command("plugins", help="[dim]Manage scanner plugins[/dim]")(plugins_command)


if __name__ == "__main__":
    app()
