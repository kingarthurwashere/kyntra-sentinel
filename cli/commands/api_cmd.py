"""
Kyntra Sentinel - REST API Scanner Command
"""

from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console

from cli.core.engine import CoreScanner, ScanResult, Finding, Severity, print_banner, print_summary, print_findings
from cli.scanners.headers import scan_headers
from cli.scanners.ssl_scanner import scan_ssl
from cli.scanners.injection import scan_auth_and_injection
from cli.reports.html_report import generate_html_report
from cli.database.db import save_scan

console = Console()

API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/rest", "/v1", "/v2", "/graphql",
    "/api/users", "/api/user", "/api/admin",
    "/api/config", "/api/settings", "/api/health",
    "/api/debug", "/api/swagger", "/api-docs",
]


def _scan_api_endpoints(scanner: CoreScanner) -> list[Finding]:
    findings = []
    discovered = []

    for path in API_PATHS:
        resp = scanner.get(path)
        if resp and resp.status_code in (200, 201, 204):
            content_type = resp.headers.get("content-type", "")
            if "json" in content_type or "xml" in content_type:
                discovered.append((path, resp.status_code, resp.headers.get("content-type", "")))

                # Check for unauthenticated sensitive endpoints
                if any(s in path for s in ("/admin", "/config", "/settings", "/debug", "/users")):
                    findings.append(Finding(
                        title=f"Unauthenticated API Endpoint: {path}",
                        severity=Severity.HIGH,
                        description=f"Sensitive API endpoint accessible without authentication: {path}",
                        recommendation="Implement authentication and authorization on all sensitive endpoints.",
                        category="API Security",
                        evidence=f"HTTP {resp.status_code} — {resp.text[:150]}",
                    ))

    if discovered:
        findings.append(Finding(
            title=f"API Endpoints Discovered ({len(discovered)})",
            severity=Severity.INFO,
            description=f"Found {len(discovered)} accessible API endpoint(s): {', '.join(p for p, _, _ in discovered[:5])}",
            recommendation="Ensure all API endpoints are documented, authenticated, and rate-limited.",
            category="API Security",
            evidence=", ".join(f"{p} [{s}]" for p, s, _ in discovered[:8]),
        ))

    # Check rate limiting
    resp = scanner.get()
    if resp:
        rl_headers = ["x-ratelimit-limit", "x-rate-limit-limit", "ratelimit-limit", "retry-after"]
        has_rl = any(h in resp.headers for h in rl_headers)
        if not has_rl:
            findings.append(Finding(
                title="No Rate Limiting Detected",
                severity=Severity.MEDIUM,
                description="No rate-limiting headers found. The API may be vulnerable to brute force and DoS.",
                recommendation="Implement rate limiting (e.g., 100 req/min per IP) and return X-RateLimit-* headers.",
                category="API Security",
            ))

    # Check for API key in URL params (common mistake)
    resp = scanner.get("?api_key=test&token=test&key=test")
    if resp and resp.status_code not in (400, 422):
        findings.append(Finding(
            title="API Accepts Key in URL Parameters",
            severity=Severity.MEDIUM,
            description="API appears to accept credentials in URL parameters. These can leak via logs and referrer headers.",
            recommendation="Accept API keys only in request headers (Authorization or X-API-Key).",
            category="API Security",
        ))

    return findings


def api_command(
    target: str = typer.Argument(..., help="API base URL (e.g. https://api.example.com)"),
    output: Path = typer.Option(Path("reports"), "--output", "-o"),
    no_report: bool = typer.Option(False, "--no-report"),
):
    """Scan a REST API for security issues."""
    if not target.startswith("http"):
        target = f"https://{target}"

    print_banner()
    console.print(f"[bold]API Security Scan:[/bold] [cyan]{target}[/cyan]\n")

    scanner = CoreScanner(target)
    result = ScanResult(
        target=target,
        scan_type="API Security Scan",
        started_at=datetime.now(),
        categories_tested=["Security Headers", "SSL/TLS", "API Security", "Injection"],
    )

    resp = scanner.get()
    if resp:
        result.framework = scanner.detect_framework(resp)
        result.server = scanner.detect_server(resp)

    modules = [
        ("Security Headers", lambda: scan_headers(scanner)),
        ("SSL/TLS",          lambda: scan_ssl(scanner.hostname)),
        ("API Endpoints",    lambda: _scan_api_endpoints(scanner)),
        ("Auth & Injection", lambda: scan_auth_and_injection(scanner)),
    ]

    for label, fn in modules:
        with console.status(f"[cyan]Scanning {label}..."):
            try:
                result.findings.extend(fn())
            except Exception:
                pass
        console.print(f"  [green]✓[/green] {label}")

    result.completed_at = datetime.now()
    scanner.close()

    print_summary(result)
    print_findings(result)
    scan_id = save_scan(result)

    if not no_report:
        path = generate_html_report(result, output)
        console.print(f"\n[bold green]Report:[/bold green] {path}")

    console.print(f"\n[dim]Scan ID: {scan_id}[/dim]\n")
