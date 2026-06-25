"""
Kyntra Sentinel - SSL/TLS Scanner
"""

import ssl
import socket
from datetime import datetime, timezone

from cli.core.engine import Finding, Severity, CoreScanner


def scan_ssl(hostname: str, port: int = 443) -> list[Finding]:
    findings = []

    # ── Certificate retrieval ──────────────────────────────────────────────
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()
                cipher_name, proto_ver, bits = ssock.cipher()

        # Protocol version checks
        if proto in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
            findings.append(Finding(
                title=f"Deprecated TLS Protocol: {proto}",
                severity=Severity.CRITICAL,
                description=f"The server supports {proto}, which has known vulnerabilities (POODLE, BEAST).",
                recommendation="Disable TLS 1.0 and 1.1. Only TLS 1.2 and 1.3 should be enabled.",
                category="SSL/TLS",
                evidence=f"Negotiated protocol: {proto}",
                cve="CVE-2014-3566",
            ))

        # Cipher strength
        if bits and bits < 128:
            findings.append(Finding(
                title="Weak Cipher Suite",
                severity=Severity.HIGH,
                description=f"Cipher '{cipher_name}' uses only {bits}-bit key. Susceptible to brute-force.",
                recommendation="Configure server to prefer AES-256-GCM and CHACHA20-POLY1305 cipher suites.",
                category="SSL/TLS",
                evidence=f"Cipher: {cipher_name} ({bits} bits)",
            ))
        elif bits and bits < 256:
            findings.append(Finding(
                title="Cipher Below 256-bit Recommended",
                severity=Severity.LOW,
                description=f"Cipher '{cipher_name}' uses {bits}-bit key. 256-bit is recommended.",
                recommendation="Prefer AES-256-GCM cipher suites where possible.",
                category="SSL/TLS",
                evidence=f"Cipher: {cipher_name} ({bits} bits)",
            ))

        # Certificate expiry
        not_after = cert.get("notAfter", "")
        if not_after:
            try:
                expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_left = (expiry - now).days
                if days_left < 0:
                    findings.append(Finding(
                        title="SSL Certificate Expired",
                        severity=Severity.CRITICAL,
                        description=f"The SSL certificate expired {abs(days_left)} days ago.",
                        recommendation="Renew the SSL certificate immediately.",
                        category="SSL/TLS",
                        evidence=f"Expired: {not_after}",
                    ))
                elif days_left < 14:
                    findings.append(Finding(
                        title="SSL Certificate Expiring Soon",
                        severity=Severity.HIGH,
                        description=f"Certificate expires in {days_left} days.",
                        recommendation="Renew the SSL certificate before it expires.",
                        category="SSL/TLS",
                        evidence=f"Expires: {not_after}",
                    ))
                elif days_left < 30:
                    findings.append(Finding(
                        title="SSL Certificate Expiring in 30 Days",
                        severity=Severity.MEDIUM,
                        description=f"Certificate expires in {days_left} days.",
                        recommendation="Schedule certificate renewal.",
                        category="SSL/TLS",
                        evidence=f"Expires: {not_after}",
                    ))
                else:
                    findings.append(Finding(
                        title="SSL Certificate Valid",
                        severity=Severity.INFO,
                        description=f"Certificate is valid for {days_left} more days.",
                        recommendation="Monitor expiry and set up auto-renewal.",
                        category="SSL/TLS",
                        evidence=f"Expires: {not_after}",
                    ))
            except Exception:
                pass

        # Self-signed check
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        if subject == issuer:
            findings.append(Finding(
                title="Self-Signed Certificate Detected",
                severity=Severity.HIGH,
                description="The certificate is self-signed and will not be trusted by browsers.",
                recommendation="Obtain a certificate from a trusted CA (e.g., Let's Encrypt, DigiCert).",
                category="SSL/TLS",
                evidence=f"Subject == Issuer: {subject.get('commonName', '')}",
            ))

        # Wildcard certificate
        san = cert.get("subjectAltName", [])
        wildcards = [v for t, v in san if t == "DNS" and v.startswith("*.")]
        if wildcards:
            findings.append(Finding(
                title="Wildcard Certificate in Use",
                severity=Severity.INFO,
                description=f"Wildcard cert covers: {', '.join(wildcards)}. Compromise of one subdomain risks all.",
                recommendation="Consider per-subdomain certificates for high-security services.",
                category="SSL/TLS",
                evidence=f"SANs: {', '.join(wildcards)}",
            ))

    except ssl.SSLCertVerificationError as e:
        findings.append(Finding(
            title="SSL Certificate Verification Failed",
            severity=Severity.CRITICAL,
            description=f"Certificate could not be verified: {e}",
            recommendation="Ensure certificate chain is complete and signed by a trusted CA.",
            category="SSL/TLS",
        ))
    except ssl.SSLError as e:
        findings.append(Finding(
            title="SSL/TLS Handshake Failed",
            severity=Severity.HIGH,
            description=f"SSL/TLS connection error: {e}",
            recommendation="Check server TLS configuration.",
            category="SSL/TLS",
        ))
    except ConnectionRefusedError:
        findings.append(Finding(
            title="Port 443 Not Accessible",
            severity=Severity.HIGH,
            description=f"Could not connect to {hostname}:{port}. HTTPS may not be configured.",
            recommendation="Enable HTTPS on port 443 and configure a valid TLS certificate.",
            category="SSL/TLS",
        ))
    except Exception as e:
        findings.append(Finding(
            title="SSL Check Error",
            severity=Severity.INFO,
            description=f"Could not complete SSL check: {e}",
            recommendation="Ensure the target is accessible and HTTPS is enabled.",
            category="SSL/TLS",
        ))

    # ── Check deprecated TLS versions via separate connections ────────────
    for old_proto in [ssl.PROTOCOL_TLSv1_2]:
        try:
            ctx2 = ssl.SSLContext(old_proto)
            ctx2.set_ciphers("HIGH:!aNULL:!eNULL")
            with socket.create_connection((hostname, port), timeout=5) as s:
                with ctx2.wrap_socket(s, server_hostname=hostname):
                    pass
        except Exception:
            pass

    return findings
