"""
Kyntra Sentinel - Next.js Scanner Command
"""

from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console

from cli.core.engine import CoreScanner, ScanResult, Finding, Severity, print_banner, print_summary, print_findings
from cli.scanners.headers import scan_headers
from cli.scanners.ssl_scanner import scan_ssl
from cli.scanners.cookies import scan_cookies
from cli.scanners.paths import scan_paths
from cli.scanners.injection import scan_auth_and_injection
from cli.reports.html_report import generate_html_report
from cli.database.db import save_scan

console = Console()


def _scan_nextjs_specific(scanner: CoreScanner) -> list[Finding]:
    findings = []

    # Detect Next.js build ID (exposed via /_next/static/)
    resp = scanner.get("/_next/static/")
    if resp and resp.status_code in (200, 403):
        findings.append(Finding(
            title="Next.js Static Asset Path Exposed",
            severity=Severity.INFO,
            description="/_next/static/ is accessible. This is normal but fingerprints Next.js version.",
            recommendation="Consider blocking directory listing on /_next/static/.",
            category="Next.js Security",
        ))

    # API routes without auth
    for api_path in ["/api/user", "/api/users", "/api/me", "/api/admin", "/api/config"]:
        resp = scanner.get(api_path)
        if resp and resp.status_code == 200:
            try:
                data = resp.json()
                if data and isinstance(data, (dict, list)):
                    findings.append(Finding(
                        title=f"Unauthenticated Next.js API Route: {api_path}",
                        severity=Severity.HIGH,
                        description=f"API route {api_path} returns data without requiring authentication.",
                        recommendation="Add authentication middleware to protect API routes.",
                        category="Next.js Security",
                        evidence=f"HTTP 200 returned JSON — {str(data)[:150]}",
                    ))
            except Exception:
                pass

    # Check for exposed source maps
    resp = scanner.get("/_next/static/chunks/main.js.map")
    if resp and resp.status_code == 200 and "mappings" in resp.text:
        findings.append(Finding(
            title="Source Maps Exposed in Production",
            severity=Severity.MEDIUM,
            description="JavaScript source maps are publicly accessible, revealing original source code.",
            recommendation="Disable source map generation in next.config.js: productionBrowserSourceMaps: false",
            category="Next.js Security",
            evidence="/.js.map returned source map content",
        ))

    # Check for Next.js telemetry/version disclosure
    resp = scanner.get("/_next/static/development/_devMiddlewareManifest.json")
    if resp and resp.status_code == 200:
        findings.append(Finding(
            title="Next.js Development Manifest Exposed",
            severity=Severity.HIGH,
            description="Development middleware manifest is accessible. Application may be in development mode.",
            recommendation="Ensure NODE_ENV=production and next build is used for production deployments.",
            category="Next.js Security",
        ))

    # Check for env variable leakage via build
    resp = scanner.get("/api/env")
    if not resp or resp.status_code != 200:
        resp = scanner.get("/_next/static/env")
    if resp and resp.status_code == 200:
        if any(k in resp.text for k in ("DATABASE_URL", "SECRET", "PASSWORD", "API_KEY")):
            findings.append(Finding(
                title="Environment Variables Leaked via API",
                severity=Severity.CRITICAL,
                description="Server-side environment variables are leaking through a public endpoint.",
                recommendation="Never expose process.env in API routes. Use NEXT_PUBLIC_ prefix only for public config.",
                category="Next.js Security",
                evidence=resp.text[:200],
            ))

    return findings


def nextjs_command(
    target: str = typer.Argument(..., help="Next.js app URL"),
    output: Path = typer.Option(Path("reports"), "--output", "-o"),
    no_report: bool = typer.Option(False, "--no-report"),
):
    """Scan a Next.js application for framework-specific vulnerabilities."""
    if not target.startswith("http"):
        target = f"https://{target}"

    print_banner()
    console.print(f"[bold]Next.js Security Scan:[/bold] [cyan]{target}[/cyan]\n")

    scanner = CoreScanner(target)
    result = ScanResult(
        target=target,
        scan_type="Next.js Application Scan",
        started_at=datetime.now(),
        framework="Next.js",
    )

    resp = scanner.get()
    if resp:
        result.server = scanner.detect_server(resp)
        result.ip_address = scanner.resolve_ip()

    modules = [
        ("Security Headers", lambda: scan_headers(scanner)),
        ("SSL/TLS",          lambda: scan_ssl(scanner.hostname)),
        ("Cookie Security",  lambda: scan_cookies(resp) if resp else []),
        ("Sensitive Paths",  lambda: scan_paths(scanner)),
        ("Auth & Injection", lambda: scan_auth_and_injection(scanner)),
        ("Next.js-Specific", lambda: _scan_nextjs_specific(scanner)),
    ]

    for label, fn in modules:
        result.categories_tested.append(label)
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
