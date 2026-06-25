"""
Kyntra Sentinel - Cookie Security Scanner
"""

import httpx
from cli.core.engine import Finding, Severity


def scan_cookies(response: httpx.Response) -> list[Finding]:
    findings = []
    cookies = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []

    # httpx stores set-cookie differently
    raw_headers = [(k.lower(), v) for k, v in response.headers.raw]
    cookie_headers = [v.decode() if isinstance(v, bytes) else v
                      for k, v in raw_headers if k == b"set-cookie" or k == "set-cookie"]

    if not cookie_headers:
        findings.append(Finding(
            title="No Cookies Observed",
            severity=Severity.INFO,
            description="No Set-Cookie headers were returned on the initial response.",
            recommendation="Verify cookie security on authenticated endpoints.",
            category="Cookie Security",
        ))
        return findings

    for raw in cookie_headers:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=")[0].strip() if parts else "unknown"
        directives = {p.split("=")[0].strip().lower(): p.split("=", 1)[1].strip() if "=" in p else True
                      for p in parts[1:]}

        # HttpOnly
        if not directives.get("httponly"):
            severity = Severity.HIGH if any(x in name.lower() for x in ("session", "auth", "token", "sid")) else Severity.MEDIUM
            findings.append(Finding(
                title=f"Cookie Missing HttpOnly: '{name}'",
                severity=severity,
                description=f"Cookie '{name}' lacks HttpOnly flag. JavaScript can read it, enabling session theft via XSS.",
                recommendation=f"Set-Cookie: {name}=...; HttpOnly; Secure; SameSite=Strict",
                category="Cookie Security",
                evidence=f"Set-Cookie: {raw[:120]}",
            ))

        # Secure flag
        if not directives.get("secure"):
            findings.append(Finding(
                title=f"Cookie Missing Secure Flag: '{name}'",
                severity=Severity.HIGH,
                description=f"Cookie '{name}' may be transmitted over unencrypted HTTP connections.",
                recommendation="Add the Secure flag to all cookies.",
                category="Cookie Security",
                evidence=f"Set-Cookie: {raw[:120]}",
            ))

        # SameSite
        samesite = directives.get("samesite", "")
        if not samesite:
            findings.append(Finding(
                title=f"Cookie Missing SameSite: '{name}'",
                severity=Severity.MEDIUM,
                description=f"Cookie '{name}' has no SameSite attribute, making it vulnerable to CSRF.",
                recommendation="Add SameSite=Strict or SameSite=Lax to the cookie.",
                category="Cookie Security",
                evidence=f"Set-Cookie: {raw[:120]}",
            ))
        elif samesite.lower() == "none" and not directives.get("secure"):
            findings.append(Finding(
                title=f"SameSite=None Without Secure: '{name}'",
                severity=Severity.HIGH,
                description=f"Cookie '{name}' uses SameSite=None but is missing the Secure flag.",
                recommendation="SameSite=None requires the Secure attribute.",
                category="Cookie Security",
                evidence=f"Set-Cookie: {raw[:120]}",
            ))

        # Max-Age / Expires for session tokens
        is_session_cookie = any(x in name.lower() for x in ("session", "sess", "sid", "auth"))
        has_expiry = directives.get("max-age") or directives.get("expires")
        if is_session_cookie and not has_expiry:
            findings.append(Finding(
                title=f"Session Cookie Has No Expiry: '{name}'",
                severity=Severity.LOW,
                description=f"'{name}' has no Max-Age or Expires. It persists until the browser is closed.",
                recommendation="Set an appropriate Max-Age for session cookies.",
                category="Cookie Security",
                evidence=f"Set-Cookie: {raw[:120]}",
            ))

    return findings
