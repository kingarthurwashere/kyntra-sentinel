"""
Kyntra Sentinel - Security Headers Scanner
"""

from cli.core.engine import Finding, Severity, CoreScanner


def scan_headers(scanner: CoreScanner) -> list[Finding]:
    findings = []
    resp = scanner.get()
    if not resp:
        return findings

    headers = {k.lower(): v for k, v in resp.headers.items()}

    # ── Strict-Transport-Security ──────────────────────────────────────────
    hsts = headers.get("strict-transport-security", "")
    if not hsts:
        findings.append(Finding(
            title="Missing HSTS Header",
            severity=Severity.HIGH,
            description="HTTP Strict Transport Security (HSTS) is not set. Browsers may allow downgrade attacks.",
            recommendation="Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            category="Security Headers",
            evidence="Header not present",
        ))
    elif "max-age" in hsts:
        age = _extract_max_age(hsts)
        if age < 31536000:
            findings.append(Finding(
                title="Weak HSTS max-age",
                severity=Severity.MEDIUM,
                description=f"HSTS max-age is {age}s (< 1 year). Consider increasing to 31536000.",
                recommendation="Set max-age=31536000; includeSubDomains; preload",
                category="Security Headers",
                evidence=f"Strict-Transport-Security: {hsts}",
            ))

    # ── Content-Security-Policy ────────────────────────────────────────────
    csp = headers.get("content-security-policy", "")
    if not csp:
        findings.append(Finding(
            title="Missing Content-Security-Policy",
            severity=Severity.HIGH,
            description="No CSP header found. The application is vulnerable to XSS and data injection attacks.",
            recommendation="Implement a strict Content-Security-Policy. Start with: default-src 'self'",
            category="Security Headers",
        ))
    else:
        if "unsafe-inline" in csp:
            findings.append(Finding(
                title="CSP Allows 'unsafe-inline'",
                severity=Severity.MEDIUM,
                description="The CSP header permits inline scripts/styles, weakening XSS protection.",
                recommendation="Remove 'unsafe-inline' and use nonces or hashes instead.",
                category="Security Headers",
                evidence=f"Content-Security-Policy: {csp[:200]}",
            ))
        if "unsafe-eval" in csp:
            findings.append(Finding(
                title="CSP Allows 'unsafe-eval'",
                severity=Severity.MEDIUM,
                description="'unsafe-eval' allows eval() and similar functions, creating XSS risk.",
                recommendation="Remove 'unsafe-eval' from CSP.",
                category="Security Headers",
                evidence=f"Content-Security-Policy: {csp[:200]}",
            ))
        if "default-src *" in csp or "script-src *" in csp:
            findings.append(Finding(
                title="CSP Wildcard Source",
                severity=Severity.HIGH,
                description="CSP uses a wildcard (*) source, which defeats its purpose.",
                recommendation="Restrict sources to specific trusted origins.",
                category="Security Headers",
                evidence=f"Content-Security-Policy: {csp[:200]}",
            ))

    # ── X-Frame-Options ────────────────────────────────────────────────────
    xfo = headers.get("x-frame-options", "")
    if not xfo:
        findings.append(Finding(
            title="Missing X-Frame-Options",
            severity=Severity.MEDIUM,
            description="The application may be vulnerable to clickjacking attacks.",
            recommendation="Add: X-Frame-Options: DENY  (or SAMEORIGIN if framing is needed internally)",
            category="Security Headers",
        ))
    elif xfo.upper() not in ("DENY", "SAMEORIGIN"):
        findings.append(Finding(
            title="Permissive X-Frame-Options",
            severity=Severity.LOW,
            description=f"X-Frame-Options is set to '{xfo}', which may not fully prevent clickjacking.",
            recommendation="Set X-Frame-Options: DENY or SAMEORIGIN",
            category="Security Headers",
            evidence=f"X-Frame-Options: {xfo}",
        ))

    # ── X-Content-Type-Options ─────────────────────────────────────────────
    xcto = headers.get("x-content-type-options", "")
    if not xcto:
        findings.append(Finding(
            title="Missing X-Content-Type-Options",
            severity=Severity.LOW,
            description="Browser MIME-type sniffing can be exploited for XSS.",
            recommendation="Add: X-Content-Type-Options: nosniff",
            category="Security Headers",
        ))

    # ── Referrer-Policy ────────────────────────────────────────────────────
    rp = headers.get("referrer-policy", "")
    if not rp:
        findings.append(Finding(
            title="Missing Referrer-Policy",
            severity=Severity.LOW,
            description="Referrer information may leak sensitive URL paths to third parties.",
            recommendation="Add: Referrer-Policy: strict-origin-when-cross-origin",
            category="Security Headers",
        ))

    # ── Permissions-Policy ─────────────────────────────────────────────────
    pp = headers.get("permissions-policy", "") or headers.get("feature-policy", "")
    if not pp:
        findings.append(Finding(
            title="Missing Permissions-Policy",
            severity=Severity.LOW,
            description="No Permissions-Policy header controls access to browser features (camera, mic, geolocation).",
            recommendation="Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
            category="Security Headers",
        ))

    # ── Server Header Disclosure ───────────────────────────────────────────
    server = headers.get("server", "")
    if server and any(c.isdigit() for c in server):
        findings.append(Finding(
            title="Server Version Disclosure",
            severity=Severity.INFO,
            description=f"Server header reveals version information: '{server}'",
            recommendation="Configure your server to return a generic 'Server' header or remove it entirely.",
            category="Security Headers",
            evidence=f"Server: {server}",
        ))

    # ── X-Powered-By Disclosure ────────────────────────────────────────────
    xpb = headers.get("x-powered-by", "")
    if xpb:
        findings.append(Finding(
            title="X-Powered-By Header Exposes Technology",
            severity=Severity.INFO,
            description=f"X-Powered-By reveals the backend technology stack: '{xpb}'",
            recommendation="Remove the X-Powered-By header from server responses.",
            category="Security Headers",
            evidence=f"X-Powered-By: {xpb}",
        ))

    return findings


def _extract_max_age(hsts_value: str) -> int:
    import re
    m = re.search(r"max-age=(\d+)", hsts_value, re.IGNORECASE)
    return int(m.group(1)) if m else 0
