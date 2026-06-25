"""
Kyntra Sentinel - Core Scanner Engine
"""

import re
import ssl
import socket
import time
from datetime import datetime
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from urllib.parse import urlparse

import httpx
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.live import Live
from rich.panel import Panel
from rich.text import Text
from rich.table import Table
from rich import box

console = Console()


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}

SEVERITY_ICONS = {
    Severity.CRITICAL: "💀",
    Severity.HIGH: "🔴",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "ℹ️",
}


@dataclass
class Finding:
    title: str
    severity: Severity
    description: str
    recommendation: str
    category: str
    evidence: str = ""
    cve: str = ""
    cvss: float = 0.0


@dataclass
class ScanResult:
    target: str
    scan_type: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    framework: str = "Unknown"
    server: str = "Unknown"
    ip_address: str = ""
    findings: list[Finding] = field(default_factory=list)
    categories_tested: list[str] = field(default_factory=list)

    @property
    def critical_count(self):
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self):
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def medium_count(self):
        return sum(1 for f in self.findings if f.severity == Severity.MEDIUM)

    @property
    def low_count(self):
        return sum(1 for f in self.findings if f.severity == Severity.LOW)

    @property
    def info_count(self):
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    @property
    def total_count(self):
        return len(self.findings)

    @property
    def risk_score(self):
        score = (
            self.critical_count * 10 +
            self.high_count * 7 +
            self.medium_count * 4 +
            self.low_count * 1
        )
        return min(100, score)


class CoreScanner:
    """Base scanner with shared utilities."""

    def __init__(self, target: str, timeout: int = 10, verbose: bool = False):
        self.target = target.rstrip("/")
        self.timeout = timeout
        self.verbose = verbose
        self.parsed = urlparse(target)
        self.hostname = self.parsed.hostname or target
        self.client = httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            verify=False,
            headers={
                "User-Agent": "KyntraSentinel/1.0 Security-Scanner",
                "Accept": "text/html,application/xhtml+xml,application/json,*/*",
            },
        )

    def get(self, path: str = "", **kwargs) -> Optional[httpx.Response]:
        url = f"{self.target}{path}" if path else self.target
        try:
            return self.client.get(url, **kwargs)
        except Exception:
            return None

    def head(self, path: str = "") -> Optional[httpx.Response]:
        url = f"{self.target}{path}" if path else self.target
        try:
            return self.client.head(url)
        except Exception:
            return None

    def resolve_ip(self) -> str:
        try:
            return socket.gethostbyname(self.hostname)
        except Exception:
            return ""

    def detect_framework(self, response: httpx.Response) -> str:
        headers = {k.lower(): v for k, v in response.headers.items()}
        body = response.text.lower()
        server = headers.get("server", "").lower()
        powered = headers.get("x-powered-by", "").lower()

        if "next.js" in body or "__next" in body or "_next/static" in body:
            return "Next.js"
        if "django" in powered or "csrftoken" in response.cookies or "django" in body:
            return "Django"
        if "laravel" in headers.get("set-cookie", "").lower() or "laravel" in body:
            return "Laravel"
        if "wordpress" in body or "wp-content" in body:
            return "WordPress"
        if "react" in body and "react-dom" in body:
            return "React"
        if "vue" in body and ("vue.js" in body or "vue.min.js" in body):
            return "Vue.js"
        if "angular" in body or "ng-version" in body:
            return "Angular"
        if "express" in powered or "express" in server:
            return "Express.js"
        if "flask" in powered or "werkzeug" in server:
            return "Flask"
        if "rails" in powered or "phusion" in server:
            return "Ruby on Rails"
        return "Unknown"

    def detect_server(self, response: httpx.Response) -> str:
        server = response.headers.get("server", "")
        powered = response.headers.get("x-powered-by", "")
        if server:
            return server
        if powered:
            return powered
        return "Unknown"

    def is_reachable(self) -> bool:
        resp = self.get()
        return resp is not None and resp.status_code < 600

    def close(self):
        self.client.close()


def print_banner():
    console.print()
    banner = Text()
    banner.append("  ██╗  ██╗██╗   ██╗███╗  ██╗████████╗██████╗  █████╗ \n", style="bold cyan")
    banner.append("  ██║ ██╔╝╚██╗ ██╔╝████╗ ██║╚══██╔══╝██╔══██╗██╔══██╗\n", style="bold cyan")
    banner.append("  █████╔╝  ╚████╔╝ ██╔██╗██║   ██║   ██████╔╝███████║\n", style="cyan")
    banner.append("  ██╔═██╗   ╚██╔╝  ██║╚████║   ██║   ██╔══██╗██╔══██║\n", style="cyan")
    banner.append("  ██║  ██╗   ██║   ██║ ╚███║   ██║   ██║  ██║██║  ██║\n", style="bold blue")
    banner.append("  ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚══╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝\n", style="bold blue")
    banner.append("  SENTINEL  ·  Web & Mobile Security Scanner  ·  v1.0.0\n", style="bold white")
    banner.append("  Kyntra Technologies  ·  Harare, Zimbabwe", style="dim")
    console.print(Panel(banner, box=box.DOUBLE_EDGE, border_style="cyan", padding=(0, 1)))
    console.print()


def print_summary(result: ScanResult):
    """Print the final scan summary table."""
    console.print()
    console.rule("[bold cyan]Scan Summary[/bold cyan]")
    console.print()

    # Stats table
    table = Table(box=box.SIMPLE_HEAD, show_header=False, padding=(0, 2))
    table.add_column("Label", style="dim", width=12)
    table.add_column("Value", style="bold")

    def sev_row(label, count, color):
        table.add_row(f"{label:<10}", f"[{color}]{count}[/{color}]")

    sev_row("Critical", result.critical_count, "bold red")
    sev_row("High", result.high_count, "red")
    sev_row("Medium", result.medium_count, "yellow")
    sev_row("Low", result.low_count, "blue")
    sev_row("Info", result.info_count, "dim")
    table.add_row("─" * 10, "─" * 6)
    table.add_row("Total", f"[bold white]{result.total_count}[/bold white]")
    table.add_row("Risk Score", f"[{'bold red' if result.risk_score >= 70 else 'yellow' if result.risk_score >= 30 else 'green'}]{result.risk_score}/100[/]")

    console.print(table)


def print_findings(result: ScanResult):
    """Print all findings grouped by severity."""
    if not result.findings:
        console.print("[bold green]✓ No vulnerabilities detected![/bold green]")
        return

    order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]

    for sev in order:
        group = [f for f in result.findings if f.severity == sev]
        if not group:
            continue

        color = SEVERITY_COLORS[sev]
        icon = SEVERITY_ICONS[sev]
        console.print(f"\n[{color}]{icon}  {sev.value} ({len(group)})[/{color}]")
        console.rule(style="dim")

        for finding in group:
            console.print(f"  [bold]{finding.title}[/bold]  [dim]({finding.category})[/dim]")
            console.print(f"  [dim]{finding.description}[/dim]")
            if finding.evidence:
                console.print(f"  [italic dim]Evidence: {finding.evidence[:120]}[/italic dim]")
            console.print(f"  [green]→ {finding.recommendation}[/green]")
            if finding.cve:
                console.print(f"  [blue]CVE: {finding.cve}[/blue]")
            console.print()
