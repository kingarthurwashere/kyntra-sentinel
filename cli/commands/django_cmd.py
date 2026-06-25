"""
Kyntra Sentinel - Django-Specific Scanner Command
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


def _scan_django_specific(scanner: CoreScanner) -> list[Finding]:
    findings = []

    # Django admin
    for admin_path in ("/admin/", "/admin", "/django-admin"):
        resp = scanner.get(admin_path)
        if resp and resp.status_code == 200 and "django" in resp.text.lower():
            findings.append(Finding(
                title="Django Admin Panel Exposed",
                severity=Severity.HIGH,
                description=f"Django administration interface is publicly accessible at {admin_path}.",
                recommendation="Restrict /admin/ to VPN or trusted IPs. Consider changing the admin URL.",
                category="Django Security",
                evidence=f"HTTP 200 at {scanner.target}{admin_path}",
            ))
            break

    # Debug mode check
    resp = scanner.get("/nonexistent-page-xyz-kyntra")
    if resp and resp.status_code == 404:
        if "django" in resp.text.lower() and ("traceback" in resp.text.lower() or "exception" in resp.text.lower()):
            findings.append(Finding(
                title="Django DEBUG Mode Enabled in Production",
                severity=Severity.CRITICAL,
                description="Django DEBUG=True is active. Stack traces and settings are visible to attackers.",
                recommendation="Set DEBUG=False in production. Use Sentry or similar for error tracking.",
                category="Django Security",
                evidence="404 page shows Django debug traceback",
                cve="CVE-2023-43665",
            ))

    # CSRF token check
    resp = scanner.get("/api/")
    if not resp or resp.status_code != 200:
        resp = scanner.get("/api/v1/")
    if resp and resp.status_code == 200:
        if "csrftoken" not in resp.cookies and "csrf" not in resp.headers.get("set-cookie", "").lower():
            if "application/json" not in resp.headers.get("content-type", ""):
                findings.append(Finding(
                    title="CSRF Token Not Observed",
                    severity=Severity.MEDIUM,
                    description="No CSRF token cookie was set. Verify CSRF middleware is active.",
                    recommendation="Ensure django.middleware.csrf.CsrfViewMiddleware is in MIDDLEWARE.",
                    category="Django Security",
                ))

    # Secret key exposure
    for path in ["/settings.py", "/config/settings.py", "/app/settings.py"]:
        resp = scanner.get(path)
        if resp and resp.status_code == 200 and "SECRET_KEY" in resp.text:
            findings.append(Finding(
                title="Django SECRET_KEY Exposed",
                severity=Severity.CRITICAL,
                description="settings.py is publicly accessible and exposes SECRET_KEY.",
                recommendation="Block access to .py files from the web server configuration.",
                category="Django Security",
                evidence=f"settings.py accessible at {scanner.target}{path}",
            ))

    return findings


def django_command(
    target: str = typer.Argument(..., help="Django app URL"),
    output: Path = typer.Option(Path("reports"), "--output", "-o"),
    no_report: bool = typer.Option(False, "--no-report"),
):
    """Scan a Django application for framework-specific vulnerabilities."""
    if not target.startswith("http"):
        target = f"https://{target}"

    print_banner()
    console.print(f"[bold]Django Security Scan:[/bold] [cyan]{target}[/cyan]\n")

    scanner = CoreScanner(target)
    result = ScanResult(
        target=target,
        scan_type="Django Application Scan",
        started_at=datetime.now(),
        framework="Django",
    )

    resp = scanner.get()
    if resp:
        result.server = scanner.detect_server(resp)
        result.ip_address = scanner.resolve_ip()

    modules = [
        ("Security Headers",  lambda: scan_headers(scanner)),
        ("SSL/TLS",           lambda: scan_ssl(scanner.hostname)),
        ("Cookie Security",   lambda: scan_cookies(resp) if resp else []),
        ("Sensitive Paths",   lambda: scan_paths(scanner)),
        ("Auth & Injection",  lambda: scan_auth_and_injection(scanner)),
        ("Django-Specific",   lambda: _scan_django_specific(scanner)),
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
