"""
Kyntra Sentinel - HTML Report Generator
"""

import json
from datetime import datetime
from pathlib import Path

from cli.core.engine import ScanResult, Severity, SEVERITY_COLORS


def generate_html_report(result: ScanResult, output_dir: Path) -> str:
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_target = result.target.replace("https://", "").replace("http://", "").replace("/", "-").replace(":", "-")
    date_str = result.started_at.strftime("%Y-%m-%d")
    filename = f"{safe_target}-{date_str}.html"
    path = output_dir / filename

    findings_by_sev = {s: [] for s in Severity}
    for f in result.findings:
        findings_by_sev[f.severity].append(f)

    sev_colors = {
        Severity.CRITICAL: "#dc2626",
        Severity.HIGH: "#ea580c",
        Severity.MEDIUM: "#d97706",
        Severity.LOW: "#2563eb",
        Severity.INFO: "#6b7280",
    }
    sev_bg = {
        Severity.CRITICAL: "#fef2f2",
        Severity.HIGH: "#fff7ed",
        Severity.MEDIUM: "#fffbeb",
        Severity.LOW: "#eff6ff",
        Severity.INFO: "#f9fafb",
    }

    def findings_html():
        if not result.findings:
            return '<p class="no-findings">✓ No vulnerabilities detected.</p>'
        html = ""
        for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
            group = findings_by_sev[sev]
            if not group:
                continue
            color = sev_colors[sev]
            bg = sev_bg[sev]
            html += f'<div class="sev-group"><h3 style="color:{color}">{sev.value} ({len(group)})</h3>'
            for f in group:
                html += f"""
                <div class="finding" style="border-left:4px solid {color};background:{bg}">
                  <div class="finding-title">{f.title}</div>
                  <div class="finding-meta">
                    <span class="badge" style="background:{color}20;color:{color}">{sev.value}</span>
                    <span class="category">{f.category}</span>
                    {f'<span class="cve">{f.cve}</span>' if f.cve else ''}
                  </div>
                  <p class="finding-desc">{f.description}</p>
                  {f'<div class="evidence"><strong>Evidence:</strong> <code>{f.evidence[:200]}</code></div>' if f.evidence else ''}
                  <div class="recommendation"><span>→</span> {f.recommendation}</div>
                </div>"""
            html += "</div>"
        return html

    risk_color = "#dc2626" if result.risk_score >= 70 else "#d97706" if result.risk_score >= 30 else "#16a34a"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Kyntra Sentinel — {result.target}</title>
<style>
  :root {{
    --kyntra-dark: #0a0e1a;
    --kyntra-blue: #0ea5e9;
    --kyntra-cyan: #06b6d4;
    --bg: #f8fafc;
    --card: #ffffff;
    --text: #1e293b;
    --muted: #64748b;
    --border: #e2e8f0;
    --radius: 8px;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }}
  .header {{ background: var(--kyntra-dark); color: white; padding: 2rem 3rem; display: flex; justify-content: space-between; align-items: center; }}
  .header-brand {{ display: flex; align-items: center; gap: 1rem; }}
  .logo {{ font-size: 1.5rem; font-weight: 800; letter-spacing: -0.5px; color: var(--kyntra-cyan); }}
  .logo span {{ color: white; }}
  .header-meta {{ text-align: right; font-size: 0.8rem; color: #94a3b8; }}
  .header-meta .target {{ font-size: 1rem; color: #e2e8f0; font-weight: 600; margin-bottom: 0.25rem; }}
  .container {{ max-width: 1100px; margin: 0 auto; padding: 2rem 1.5rem; }}
  .summary-grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 1rem; margin-bottom: 2rem; }}
  .stat-card {{ background: var(--card); border-radius: var(--radius); padding: 1rem; text-align: center; border: 1px solid var(--border); box-shadow: 0 1px 3px rgba(0,0,0,0.06); }}
  .stat-number {{ font-size: 2rem; font-weight: 800; line-height: 1; }}
  .stat-label {{ font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); margin-top: 0.25rem; }}
  .info-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin-bottom: 2rem; }}
  .info-card {{ background: var(--card); border-radius: var(--radius); padding: 1.25rem; border: 1px solid var(--border); }}
  .info-label {{ font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.25rem; }}
  .info-value {{ font-weight: 600; font-size: 0.95rem; }}
  .risk-bar-wrap {{ background: var(--card); border-radius: var(--radius); padding: 1.5rem; border: 1px solid var(--border); margin-bottom: 2rem; }}
  .risk-bar-label {{ font-size: 0.85rem; color: var(--muted); margin-bottom: 0.5rem; }}
  .risk-bar-track {{ height: 12px; background: #e2e8f0; border-radius: 6px; overflow: hidden; }}
  .risk-bar-fill {{ height: 100%; background: {risk_color}; border-radius: 6px; transition: width 1s; width: {result.risk_score}%; }}
  .risk-score {{ font-size: 1.5rem; font-weight: 800; color: {risk_color}; }}
  .section-title {{ font-size: 1.25rem; font-weight: 700; margin-bottom: 1rem; padding-bottom: 0.5rem; border-bottom: 2px solid var(--border); color: var(--kyntra-dark); }}
  .sev-group {{ margin-bottom: 1.5rem; }}
  .sev-group h3 {{ font-size: 0.9rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.75rem; }}
  .finding {{ background: white; border-radius: var(--radius); padding: 1.25rem; margin-bottom: 0.75rem; box-shadow: 0 1px 2px rgba(0,0,0,0.05); }}
  .finding-title {{ font-weight: 700; font-size: 0.95rem; margin-bottom: 0.5rem; }}
  .finding-meta {{ display: flex; gap: 0.5rem; align-items: center; margin-bottom: 0.5rem; flex-wrap: wrap; }}
  .badge {{ font-size: 0.65rem; font-weight: 700; padding: 0.15rem 0.5rem; border-radius: 99px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .category {{ font-size: 0.75rem; color: var(--muted); }}
  .cve {{ font-size: 0.72rem; color: #6b21a8; background: #f3e8ff; padding: 0.1rem 0.4rem; border-radius: 4px; }}
  .finding-desc {{ font-size: 0.875rem; color: var(--muted); margin-bottom: 0.5rem; }}
  .evidence {{ font-size: 0.8rem; background: #f1f5f9; border-radius: 4px; padding: 0.5rem 0.75rem; margin-bottom: 0.5rem; word-break: break-all; }}
  .evidence code {{ font-family: monospace; font-size: 0.8rem; }}
  .recommendation {{ font-size: 0.85rem; color: #166534; background: #f0fdf4; padding: 0.5rem 0.75rem; border-radius: 4px; }}
  .recommendation span {{ font-weight: bold; }}
  .no-findings {{ color: #166534; font-weight: 600; background: #f0fdf4; padding: 1rem; border-radius: var(--radius); border: 1px solid #86efac; }}
  .footer {{ text-align: center; padding: 2rem; font-size: 0.8rem; color: var(--muted); border-top: 1px solid var(--border); margin-top: 2rem; }}
  @media (max-width: 768px) {{ .summary-grid {{ grid-template-columns: repeat(3, 1fr); }} .info-grid {{ grid-template-columns: 1fr; }} }}
</style>
</head>
<body>
<div class="header">
  <div class="header-brand">
    <div>
      <div class="logo">KYNTRA <span>SENTINEL</span></div>
      <div style="font-size:0.75rem;color:#94a3b8;margin-top:0.25rem">Security Vulnerability Report</div>
    </div>
  </div>
  <div class="header-meta">
    <div class="target">{result.target}</div>
    <div>Scan Type: {result.scan_type}</div>
    <div>Generated: {result.started_at.strftime('%B %d, %Y at %H:%M UTC')}</div>
  </div>
</div>

<div class="container">
  <!-- Summary Stats -->
  <div class="summary-grid">
    <div class="stat-card"><div class="stat-number" style="color:#dc2626">{result.critical_count}</div><div class="stat-label">Critical</div></div>
    <div class="stat-card"><div class="stat-number" style="color:#ea580c">{result.high_count}</div><div class="stat-label">High</div></div>
    <div class="stat-card"><div class="stat-number" style="color:#d97706">{result.medium_count}</div><div class="stat-label">Medium</div></div>
    <div class="stat-card"><div class="stat-number" style="color:#2563eb">{result.low_count}</div><div class="stat-label">Low</div></div>
    <div class="stat-card"><div class="stat-number" style="color:#6b7280">{result.info_count}</div><div class="stat-label">Info</div></div>
    <div class="stat-card"><div class="stat-number">{result.total_count}</div><div class="stat-label">Total</div></div>
  </div>

  <!-- Target Info -->
  <div class="info-grid">
    <div class="info-card"><div class="info-label">Target</div><div class="info-value">{result.target}</div></div>
    <div class="info-card"><div class="info-label">Framework</div><div class="info-value">{result.framework}</div></div>
    <div class="info-card"><div class="info-label">Server</div><div class="info-value">{result.server}</div></div>
    <div class="info-card"><div class="info-label">IP Address</div><div class="info-value">{result.ip_address or 'N/A'}</div></div>
    <div class="info-card"><div class="info-label">Scan Duration</div><div class="info-value">{round((result.completed_at - result.started_at).total_seconds(), 1) if result.completed_at else 'N/A'}s</div></div>
    <div class="info-card"><div class="info-label">Categories Tested</div><div class="info-value">{len(result.categories_tested)}</div></div>
  </div>

  <!-- Risk Score -->
  <div class="risk-bar-wrap">
    <div class="risk-bar-label">Overall Risk Score: <span class="risk-score">{result.risk_score}</span> / 100</div>
    <div class="risk-bar-track"><div class="risk-bar-fill"></div></div>
  </div>

  <!-- Findings -->
  <div class="section-title">Vulnerability Findings</div>
  {findings_html()}
</div>

<div class="footer">
  Generated by <strong>Kyntra Sentinel v1.0.0</strong> · Kyntra Technologies · Harare, Zimbabwe<br>
  <em>This report is confidential. For authorized security testing only.</em>
</div>
</body>
</html>"""

    path.write_text(html, encoding="utf-8")
    return str(path)
