"""
Kyntra Sentinel - Sensitive Path & Information Disclosure Scanner
"""

from cli.core.engine import Finding, Severity, CoreScanner

SENSITIVE_PATHS = [
    # Env / config files
    ("/.env", Severity.CRITICAL, "Environment file may expose DB credentials, API keys, secrets."),
    ("/.env.local", Severity.CRITICAL, "Local env file exposed."),
    ("/.env.production", Severity.CRITICAL, "Production env file exposed."),
    ("/.env.backup", Severity.CRITICAL, "Backup env file exposed."),
    ("/config.php", Severity.CRITICAL, "PHP config file may contain credentials."),
    ("/config.yml", Severity.HIGH, "YAML config file exposed."),
    ("/config.yaml", Severity.HIGH, "YAML config file exposed."),
    ("/wp-config.php", Severity.CRITICAL, "WordPress config with DB credentials exposed."),
    ("/settings.py", Severity.HIGH, "Django settings file exposed."),
    ("/application.properties", Severity.HIGH, "Spring Boot config exposed."),

    # Version control
    ("/.git/HEAD", Severity.HIGH, "Git repository metadata exposed — source code may be recoverable."),
    ("/.git/config", Severity.HIGH, "Git config exposed — may reveal remote URLs and credentials."),
    ("/.svn/entries", Severity.HIGH, "SVN repository metadata exposed."),
    ("/.hg/store/data", Severity.HIGH, "Mercurial repository data exposed."),

    # Backup / temp files
    ("/backup.zip", Severity.CRITICAL, "Site backup archive is publicly accessible."),
    ("/backup.tar.gz", Severity.CRITICAL, "Site backup archive exposed."),
    ("/db.sql", Severity.CRITICAL, "SQL database dump is publicly accessible."),
    ("/database.sql", Severity.CRITICAL, "SQL database dump exposed."),
    ("/dump.sql", Severity.CRITICAL, "SQL dump exposed."),

    # Admin panels
    ("/admin", Severity.INFO, "Admin panel accessible. Verify authentication is enforced."),
    ("/admin/login", Severity.INFO, "Admin login page found."),
    ("/wp-admin", Severity.INFO, "WordPress admin panel found."),
    ("/wp-login.php", Severity.MEDIUM, "WordPress login page exposed. Consider IP restriction."),
    ("/phpmyadmin", Severity.HIGH, "phpMyAdmin interface found — should not be publicly accessible."),
    ("/pma", Severity.HIGH, "phpMyAdmin alias found."),

    # Debug / info pages
    ("/info.php", Severity.HIGH, "phpinfo() page exposed — reveals PHP config and environment."),
    ("/phpinfo.php", Severity.HIGH, "phpinfo() page exposed."),
    ("/server-status", Severity.MEDIUM, "Apache server status page exposed."),
    ("/server-info", Severity.MEDIUM, "Apache server info page exposed."),
    ("/_profiler", Severity.HIGH, "Symfony profiler exposed in production."),
    ("/debug", Severity.MEDIUM, "Debug endpoint found."),
    ("/console", Severity.HIGH, "Console/REPL interface may be accessible."),
    ("/actuator", Severity.HIGH, "Spring Boot Actuator found — may expose metrics and env vars."),
    ("/actuator/env", Severity.CRITICAL, "Spring Boot Actuator /env exposes all environment variables."),
    ("/actuator/heapdump", Severity.CRITICAL, "Heap dump endpoint accessible — may contain secrets in memory."),

    # API documentation
    ("/swagger", Severity.INFO, "Swagger UI found."),
    ("/swagger-ui.html", Severity.INFO, "Swagger UI found."),
    ("/api/swagger", Severity.INFO, "API Swagger docs found."),
    ("/api-docs", Severity.INFO, "API documentation exposed."),
    ("/openapi.json", Severity.INFO, "OpenAPI spec exposed."),
    ("/graphql", Severity.INFO, "GraphQL endpoint found."),
    ("/graphiql", Severity.MEDIUM, "GraphiQL IDE accessible — disable in production."),

    # Log files
    ("/logs/error.log", Severity.HIGH, "Error log publicly accessible — may expose stack traces."),
    ("/error.log", Severity.HIGH, "Error log exposed."),
    ("/access.log", Severity.MEDIUM, "Access log exposed."),
    ("/app.log", Severity.HIGH, "Application log exposed."),

    # Package files
    ("/package.json", Severity.INFO, "package.json exposed — reveals dependency versions."),
    ("/composer.json", Severity.INFO, "composer.json exposed."),
    ("/requirements.txt", Severity.INFO, "requirements.txt exposed — reveals Python dependencies."),
    ("/Gemfile", Severity.INFO, "Gemfile exposed."),
    ("/yarn.lock", Severity.INFO, "yarn.lock exposed."),

    # Robots & sitemaps
    ("/robots.txt", Severity.INFO, "robots.txt may reveal hidden paths."),
    ("/sitemap.xml", Severity.INFO, "Sitemap exposes URL structure."),
]


def scan_paths(scanner: CoreScanner) -> list[Finding]:
    findings = []

    for path, severity, description in SENSITIVE_PATHS:
        resp = scanner.get(path)
        if resp is None:
            continue

        if resp.status_code in (200, 206):
            content = resp.text[:500] if resp.text else ""

            # Extra-confirm some paths by looking at content
            if path in ("/.env", "/.env.local", "/.env.production") and "=" not in content:
                continue  # Likely a custom 200 with generic content

            if path == "/.git/HEAD" and "ref:" not in content and "sha1" not in content.lower():
                continue

            findings.append(Finding(
                title=f"Sensitive Path Accessible: {path}",
                severity=severity,
                description=description,
                recommendation=f"Restrict access to '{path}'. This file/endpoint should not be publicly accessible.",
                category="Information Disclosure",
                evidence=f"HTTP {resp.status_code} — {content[:200]}",
            ))

        elif resp.status_code in (401, 403):
            # Resource exists but is protected — lower severity info
            if severity in (Severity.CRITICAL, Severity.HIGH) and path in (
                "/phpmyadmin", "/.env", "/.git/HEAD", "/actuator/env"
            ):
                findings.append(Finding(
                    title=f"Protected Sensitive Path Exists: {path}",
                    severity=Severity.LOW,
                    description=f"{description} Path is protected (HTTP {resp.status_code}) but exists.",
                    recommendation="Confirm access controls are correctly configured and test bypass techniques.",
                    category="Information Disclosure",
                    evidence=f"HTTP {resp.status_code}",
                ))

    return findings
