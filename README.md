# Kyntra Sentinel 🛡️

**Web & Mobile Security Scanner** by [Kyntra Technologies](https://kyntra.co.zw) · Harare, Zimbabwe

A powerful terminal-first security toolkit for scanning web applications, REST APIs, and infrastructure for vulnerabilities and misconfigurations.

---

## Installation

```bash
# Clone the repository
git clone https://github.com/kyntra/sentinel.git
cd kyntra-sentinel

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install as a CLI tool
pip install -e .
```

## Quick Start

Activate the virtual environment first, then run the commands:

```bash
# Activate environment
source .venv/bin/activate

# Scan any website
kyntra scan https://example.com

# Scan a Django application
kyntra django https://myapp.com

# Scan a Next.js application
kyntra nextjs https://myapp.com

# Audit SSL/TLS
kyntra ssl example.com

# Scan a REST API
kyntra api https://api.example.com

# View scan history
kyntra history

# Regenerate latest report
kyntra report latest --format html

# Update signatures
kyntra update

# List plugins
kyntra plugins list
```

## What It Scans

| Category              | Checks |
|-----------------------|--------|
| Security Headers      | HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, Server disclosure |
| SSL/TLS               | Certificate validity, expiry, weak ciphers, deprecated protocols, self-signed certs |
| Cookie Security       | HttpOnly, Secure, SameSite, session expiry |
| Sensitive Paths       | .env, .git, phpMyAdmin, admin panels, backup files, debug endpoints |
| Injection             | SQL injection (error-based), XSS, SSTI, open redirects, CORS misconfiguration |
| API Security          | Unauthenticated endpoints, rate limiting, API key exposure |
| Django-Specific       | DEBUG mode, admin exposure, CSRF, SECRET_KEY leakage |
| Next.js-Specific      | Source maps, env leakage, unauthenticated API routes, dev mode |

## Severity Levels

| Level    | Description |
|----------|-------------|
| 💀 CRITICAL | Immediate risk — active exploitation likely |
| 🔴 HIGH    | Serious vulnerability requiring urgent fix |
| 🟡 MEDIUM  | Notable risk worth addressing soon |
| 🔵 LOW     | Minor issues or hardening opportunities |
| ℹ️ INFO    | Informational — useful context |

## Report Formats

Reports are saved to `reports/` in HTML format with:
- Executive summary with risk score
- Full findings grouped by severity
- Evidence and remediation for each finding
- Target metadata (framework, server, IP)

## Folder Structure

```
kyntra-sentinel/
├── cli/
│   ├── main.py              # CLI entry point
│   ├── commands/            # Command handlers
│   │   ├── scan.py          # kyntra scan
│   │   ├── ssl_cmd.py       # kyntra ssl
│   │   ├── api_cmd.py       # kyntra api
│   │   ├── django_cmd.py    # kyntra django
│   │   ├── nextjs_cmd.py    # kyntra nextjs
│   │   ├── report_cmd.py    # kyntra report
│   │   ├── history_cmd.py   # kyntra history
│   │   ├── update_cmd.py    # kyntra update
│   │   └── plugins_cmd.py   # kyntra plugins
│   ├── core/
│   │   └── engine.py        # Base scanner, data models
│   ├── scanners/            # Scanner modules
│   │   ├── headers.py       # Security headers
│   │   ├── ssl_scanner.py   # SSL/TLS
│   │   ├── cookies.py       # Cookie security
│   │   ├── paths.py         # Path/disclosure
│   │   └── injection.py     # Auth & injection
│   ├── reports/
│   │   └── html_report.py   # HTML report generator
│   └── database/
│       └── db.py            # SQLite scan history
├── tests/
├── docs/
├── pyproject.toml
└── README.md
```

## Roadmap

- [ ] WordPress scanner plugin
- [ ] Laravel scanner plugin  
- [ ] Docker host scanner
- [ ] Kubernetes cluster scanner
- [ ] Linux hardening checks
- [ ] PDF report export
- [ ] Web dashboard (React)
- [ ] CI/CD integration (GitHub Actions)
- [ ] Slack/email notifications

## Legal Disclaimer

Kyntra Sentinel is for **authorized security testing only**. Only scan systems you own or have explicit written permission to test. Unauthorized scanning is illegal.

---

© 2026 Kyntra Technologies · Harare, Zimbabwe · security@kyntra.co.zw
