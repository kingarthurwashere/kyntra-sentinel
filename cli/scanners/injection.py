"""
Kyntra Sentinel - Auth & Injection Scanner
"""

import re
import httpx
from cli.core.engine import Finding, Severity, CoreScanner

# Common login paths to probe
LOGIN_PATHS = [
    "/login", "/signin", "/sign-in", "/auth/login",
    "/user/login", "/account/login", "/api/auth",
    "/admin/login", "/wp-login.php",
]

SQL_PAYLOADS = [
    ("' OR '1'='1", "SQL injection (classic OR bypass)"),
    ("' OR 1=1--", "SQL injection (comment terminator)"),
    ("'; DROP TABLE users;--", "SQL injection (destructive - test only)"),
    ("1 UNION SELECT null--", "SQL injection (UNION-based)"),
    ("' AND SLEEP(1)--", "Blind SQL injection (time-based)"),
]

XSS_PAYLOADS = [
    ('<script>alert("KyntraSentinel")</script>', "XSS (script tag)"),
    ('"><img src=x onerror=alert(1)>', "XSS (attribute escape)"),
    ("javascript:alert(1)", "XSS (javascript: URI)"),
    ("{{7*7}}", "Server-Side Template Injection (SSTI)"),
    ("${7*7}", "SSTI (EL injection)"),
]

ERROR_SIGNATURES = [
    # SQL Errors
    (r"sql syntax.*mysql", "MySQL error", "SQL Injection"),
    (r"warning.*mysql_", "MySQL warning", "SQL Injection"),
    (r"postgresql.*error", "PostgreSQL error", "SQL Injection"),
    (r"ora-\d{4,5}", "Oracle DB error", "SQL Injection"),
    (r"microsoft.*sql.*server", "MSSQL error", "SQL Injection"),
    (r"sqlite.*exception", "SQLite error", "SQL Injection"),
    # Stack traces
    (r"traceback \(most recent call last\)", "Python stack trace", "Information Disclosure"),
    (r"at [a-z\.]+ \(.*\.js:\d+:\d+\)", "Node.js stack trace", "Information Disclosure"),
    (r"NullPointerException", "Java NPE", "Information Disclosure"),
    (r"undefined method .* for", "Ruby error", "Information Disclosure"),
    # Template injection
    (r"<title>49</title>", "SSTI confirmed (7*7=49)", "Template Injection"),
]


def scan_auth_and_injection(scanner: CoreScanner) -> list[Finding]:
    findings = []

    # ── Find login forms ───────────────────────────────────────────────────
    login_url = None
    for path in LOGIN_PATHS:
        resp = scanner.get(path)
        if resp and resp.status_code == 200 and (
            "<form" in resp.text.lower() and
            any(t in resp.text.lower() for t in ("password", "passwrd", "pwd"))
        ):
            login_url = f"{scanner.target}{path}"
            break

    if login_url:
        findings.append(Finding(
            title="Login Page Identified",
            severity=Severity.INFO,
            description=f"Login form found at {login_url}",
            recommendation="Ensure brute-force protection, MFA, and account lockout are implemented.",
            category="Authentication",
            evidence=f"URL: {login_url}",
        ))

        # Test for verbose error messages
        try:
            resp = scanner.client.post(login_url, data={
                "username": "admin", "email": "admin@test.com",
                "password": "wrongpassword123"
            })
            if resp and resp.status_code in (200, 401, 403):
                body = resp.text.lower()
                if "invalid password" in body or "wrong password" in body:
                    findings.append(Finding(
                        title="Verbose Authentication Error Message",
                        severity=Severity.MEDIUM,
                        description="Login error distinguishes between invalid username and invalid password. This aids username enumeration.",
                        recommendation="Use generic error messages like 'Invalid credentials' for all login failures.",
                        category="Authentication",
                        evidence="Response body reveals field-specific error.",
                    ))
                elif "user not found" in body or "no account" in body:
                    findings.append(Finding(
                        title="Username Enumeration via Login",
                        severity=Severity.MEDIUM,
                        description="Application reveals whether a username exists during login.",
                        recommendation="Return identical error for both wrong username and wrong password.",
                        category="Authentication",
                    ))
        except Exception:
            pass

    # ── Test GET params for injection ──────────────────────────────────────
    # Look for parameterized URLs on the homepage
    resp = scanner.get()
    if resp:
        urls_with_params = re.findall(r'href=["\']([^"\']*\?[^"\']+)["\']', resp.text)
        tested = 0
        for url in urls_with_params[:5]:  # Test up to 5 parameterized URLs
            # Make sure it's on the same domain
            if url.startswith("/") or scanner.hostname in url:
                full = url if url.startswith("http") else f"{scanner.target}{url}"
                base, qs = full.split("?", 1)
                params = dict(p.split("=", 1) if "=" in p else (p, "") for p in qs.split("&"))

                for param in list(params.keys())[:3]:
                    for payload, ptype in SQL_PAYLOADS[:3]:
                        test_params = {**params, param: payload}
                        try:
                            test_resp = scanner.client.get(base, params=test_params)
                            if test_resp:
                                body = test_resp.text.lower()
                                for pattern, desc, vuln_type in ERROR_SIGNATURES:
                                    if re.search(pattern, body, re.IGNORECASE):
                                        findings.append(Finding(
                                            title=f"Possible {vuln_type} — {desc}",
                                            severity=Severity.CRITICAL if "sql" in vuln_type.lower() else Severity.HIGH,
                                            description=f"Parameter '{param}' at '{base}' returned database error with payload.",
                                            recommendation="Use parameterized queries / prepared statements. Never concatenate user input into SQL.",
                                            category="Injection",
                                            evidence=f"Payload: {payload[:60]} → Error pattern matched: {desc}",
                                            cve="CVE-2023-23752" if "sql" in vuln_type.lower() else "",
                                        ))
                                        break
                        except Exception:
                            pass
                    tested += 1
                    if tested >= 3:
                        break

    # ── Check for open redirects ───────────────────────────────────────────
    redirect_params = ["redirect", "next", "return", "returnTo", "url", "goto", "redir"]
    for param in redirect_params:
        test_url = f"{scanner.target}?{param}=https://evil.example.com"
        try:
            resp = scanner.client.get(test_url, follow_redirects=False)
            if resp and resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location", "")
                if "evil.example.com" in loc:
                    findings.append(Finding(
                        title="Open Redirect Vulnerability",
                        severity=Severity.HIGH,
                        description=f"Parameter '{param}' causes redirect to attacker-controlled domain.",
                        recommendation="Validate redirect targets against a whitelist of allowed domains.",
                        category="Authentication",
                        evidence=f"Location: {loc}",
                    ))
        except Exception:
            pass

    # ── Check HTTP methods ─────────────────────────────────────────────────
    try:
        opts = scanner.client.request("OPTIONS", scanner.target)
        if opts:
            allow = opts.headers.get("allow", opts.headers.get("Access-Control-Allow-Methods", ""))
            dangerous = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT") if m in allow.upper()]
            if "TRACE" in dangerous:
                findings.append(Finding(
                    title="HTTP TRACE Method Enabled",
                    severity=Severity.MEDIUM,
                    description="TRACE method is enabled — enables Cross-Site Tracing (XST) attacks.",
                    recommendation="Disable TRACE method on your web server.",
                    category="Configuration",
                    evidence=f"Allow: {allow}",
                ))
            if dangerous:
                findings.append(Finding(
                    title=f"Potentially Dangerous HTTP Methods: {', '.join(dangerous)}",
                    severity=Severity.LOW,
                    description=f"Server allows methods: {', '.join(dangerous)}. Evaluate if these are necessary.",
                    recommendation="Restrict HTTP methods to GET, POST (and HEAD, OPTIONS) on public endpoints.",
                    category="Configuration",
                    evidence=f"Allow: {allow}",
                ))
    except Exception:
        pass

    # ── CORS misconfiguration check ────────────────────────────────────────
    try:
        resp = scanner.client.get(
            scanner.target,
            headers={"Origin": "https://evil.example.com"}
        )
        if resp:
            acao = resp.headers.get("access-control-allow-origin", "")
            acac = resp.headers.get("access-control-allow-credentials", "")
            if acao == "*":
                findings.append(Finding(
                    title="CORS Allows All Origins (*)",
                    severity=Severity.MEDIUM,
                    description="Wildcard CORS policy allows any website to make cross-origin requests.",
                    recommendation="Restrict CORS to specific trusted origins.",
                    category="Configuration",
                    evidence=f"Access-Control-Allow-Origin: {acao}",
                ))
            if "evil.example.com" in acao and acac.lower() == "true":
                findings.append(Finding(
                    title="CORS Wildcard with Credentials — Critical Misconfiguration",
                    severity=Severity.CRITICAL,
                    description="Server reflects arbitrary Origin and allows credentials. Any site can read authenticated responses.",
                    recommendation="Never reflect arbitrary origins when Access-Control-Allow-Credentials: true.",
                    category="Configuration",
                    evidence=f"ACAO: {acao}, ACAC: {acac}",
                    cve="CVE-2022-24440",
                ))
    except Exception:
        pass

    return findings
