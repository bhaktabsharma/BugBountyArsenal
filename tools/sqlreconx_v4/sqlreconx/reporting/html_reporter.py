"""
SQLReconX v4 — Professional HTML Reporter

v4 IMPROVEMENTS:
  - Executive summary section
  - Contributing/degrading factors displayed per finding
  - Reproducibility ratio shown
  - Secret redaction in evidence display
  - Manual review items section
  - Scan metadata (profile, duration, total requests)
"""
from pathlib import Path
from datetime import datetime, timezone
from typing import List
from sqlreconx.core.models import Finding, FindingStatus

SEVERITY_COLOR = {
    "critical": "#ff4444",
    "high":     "#ff8c42",
    "medium":   "#f5c518",
    "low":      "#4db8ff",
    "info":     "#888",
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
REDACT_KEYS = {"authorization", "cookie", "token", "password", "secret", "api_key", "x-api-key"}


def _redact_evidence(evidence: dict) -> dict:
    """Remove secrets from evidence before rendering."""
    out = {}
    for k, v in evidence.items():
        if any(r in k.lower() for r in REDACT_KEYS):
            out[k] = "***REDACTED***"
        else:
            out[k] = v
    return out


def _badge(severity: str) -> str:
    color = SEVERITY_COLOR.get(severity, "#888")
    return f'<span class="badge" style="background:{color}">{severity.upper()}</span>'


def _status_badge(status) -> str:
    sv = status.value if hasattr(status, 'value') else str(status)
    colors = {
        "CONFIRMED": "#00c853",
        "HIGH_CONFIDENCE": "#64dd17",
        "INTERESTING": "#f5c518",
        "POTENTIAL": "#ff8c42",
        "FALSE_POSITIVE": "#888",
        "NEEDS_MANUAL_REVIEW": "#ff4444",
    }
    color = colors.get(sv, "#888")
    return f'<span style="color:{color};font-weight:600">{sv.replace("_"," ")}</span>'


def _ev_table(evidence: dict) -> str:
    evidence = _redact_evidence(evidence)
    if not evidence:
        return "<em>No evidence captured.</em>"
    rows = ""
    for k, v in evidence.items():
        if k in ("duplicate_urls",):
            continue
        rows += f"<tr><td class='ek'>{k}</td><td><code>{str(v)[:300]}</code></td></tr>"
    return f"<table class='ev-table'><tbody>{rows}</tbody></table>"


def _factors_html(factors: list, kind: str) -> str:
    if not factors:
        return ""
    icon = "✅" if kind == "contributing" else "⚠️"
    color = "#00c853" if kind == "contributing" else "#ff8c42"
    items = "".join(f"<li><span style='color:{color}'>{icon}</span> {f}</li>" for f in factors)
    return f"<ul class='factors'>{items}</ul>"


def generate_html(
    findings: List[Finding],
    target: str,
    scan_id: str,
    scan_duration: float = 0.0,
    profile: str = "conservative",
    total_requests: int = 0,
    total_candidates: int = 0,
) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))

    confirmed   = sum(1 for f in findings if f.status in (FindingStatus.CONFIRMED, "CONFIRMED", "confirmed"))
    high_conf   = sum(1 for f in findings if f.status in (FindingStatus.HIGH_CONFIDENCE, "HIGH_CONFIDENCE", "high_confidence"))
    manual_rev  = sum(1 for f in findings if f.status in (FindingStatus.NEEDS_MANUAL_REVIEW, "NEEDS_MANUAL_REVIEW"))
    critical    = sum(1 for f in findings if f.severity == "critical")
    high        = sum(1 for f in findings if f.severity == "high")
    medium      = sum(1 for f in findings if f.severity == "medium")
    low         = sum(1 for f in findings if f.severity == "low")

    # Executive summary risk level
    if critical > 0 or confirmed > 0:
        risk = "CRITICAL"; risk_color = "#ff4444"
    elif high > 0 or high_conf > 0:
        risk = "HIGH"; risk_color = "#ff8c42"
    elif medium > 0:
        risk = "MEDIUM"; risk_color = "#f5c518"
    elif low > 0:
        risk = "LOW"; risk_color = "#4db8ff"
    else:
        risk = "NONE"; risk_color = "#00c853"

    # Build finding cards
    cards = ""
    for i, f in enumerate(sorted_findings):
        inj_label = f.injection_type.replace("_", " ").title()
        ev_html = _ev_table(f.evidence)
        contrib_html = _factors_html(f.contributing_factors, "contributing")
        degrade_html = _factors_html(f.degrading_factors, "degrading")
        repro_pct = int(f.reproducibility * 100) if f.reproducibility else 0
        status_str = f.status.value if hasattr(f.status, 'value') else str(f.status)

        ext_html = ""
        if f.extraction and f.extraction.tables:
            ext_rows = "".join(
                f"<li><strong>{t}:</strong> {', '.join(f.extraction.columns.get(t, ['?']))}</li>"
                for t in f.extraction.tables[:6]
            )
            ext_html = f"""
            <div class='extraction'>
              <h4>📦 Extracted Data</h4>
              <div><strong>DB:</strong> <code>{f.extraction.db_version}</code>
              | <strong>User:</strong> <code>{f.extraction.current_user}</code></div>
              <ul>{ext_rows}</ul>
            </div>"""

        cards += f"""
        <div class="finding" id="f{i}">
          <div class="finding-header" onclick="toggle('fb{i}')">
            <div class="fh-left">
              {_badge(f.severity)}
              <strong class="inj-type">{inj_label}</strong>
              <code class="param">{f.parameter}</code>
              <span class="loc">({f.injection_point})</span>
            </div>
            <div class="fh-right">
              {_status_badge(f.status)}
              &nbsp;|&nbsp; DB: <strong>{f.db_type}</strong>
              &nbsp;|&nbsp; Confidence: <strong>{int(f.confidence * 100)}%</strong>
              &nbsp;|&nbsp; Repro: <strong>{repro_pct}%</strong>
              <span class="chev">▼</span>
            </div>
          </div>
          <div class="finding-body" id="fb{i}">
            <div class="fg">
              <div>
                <h4>📌 Payload</h4>
                <pre><code>{f.payload or 'N/A'}</code></pre>
                <h4>🔍 Evidence</h4>
                {ev_html}
                {'<h4>✅ Contributing Factors</h4>' + contrib_html if f.contributing_factors else ''}
                {'<h4>⚠️ Degrading Factors</h4>' + degrade_html if f.degrading_factors else ''}
              </div>
              <div>
                <h4>🛡 Remediation</h4>
                <p class="remed">{f.remediation}</p>
                {ext_html}
                <p class="ts">Detected: {f.timestamp}</p>
                {'<p class="waf-note">WAF: ' + str(f.waf_detected) + '</p>' if f.waf_detected else ''}
              </div>
            </div>
          </div>
        </div>
        """

    no_findings = "" if findings else '<div class="no-findings">✅ No SQL injection vulnerabilities detected.</div>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>SQLReconX v4 — Assessment Report</title>
<style>
  :root {{
    --bg: #0c0c0f; --surface: #16161a; --border: #252530;
    --text: #e2e2e8; --muted: #7a7a8a; --accent: #5b8cff;
    --code-bg: #0f0f14; --radius: 8px;
    --font: 'Segoe UI',system-ui,sans-serif;
    --mono: 'Cascadia Code','Fira Code','Consolas',monospace;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: var(--font); background: var(--bg); color: var(--text); font-size:14px; line-height:1.6; }}

  .rpt-header {{ background: var(--surface); border-bottom: 1px solid var(--border); padding: 24px 40px; display:flex; justify-content:space-between; align-items:center; }}
  .rpt-header h1 {{ font-size:20px; font-weight:700; }}
  .rpt-header h1 span {{ color:var(--accent); }}
  .rpt-header .meta {{ color:var(--muted); font-size:12px; text-align:right; line-height:2; }}

  .container {{ max-width:1120px; margin:0 auto; padding:32px 40px; }}

  /* Executive summary */
  .exec-summary {{ background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); padding:20px 24px; margin-bottom:24px; }}
  .exec-summary h2 {{ font-size:13px; text-transform:uppercase; letter-spacing:1.5px; color:var(--muted); margin-bottom:12px; }}
  .risk-level {{ font-size:22px; font-weight:800; }}
  .exec-grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-top:16px; }}
  .exec-stat {{ background:var(--code-bg); border:1px solid var(--border); border-radius:6px; padding:12px; text-align:center; }}
  .exec-stat .num {{ font-size:26px; font-weight:800; }}
  .exec-stat .lbl {{ font-size:10px; text-transform:uppercase; letter-spacing:1px; color:var(--muted); margin-top:4px; }}

  .summary-grid {{ display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin-bottom:28px; }}
  .summary-card {{ background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); padding:16px; text-align:center; }}
  .summary-card .num {{ font-size:28px; font-weight:800; }}
  .summary-card .lbl {{ font-size:10px; text-transform:uppercase; letter-spacing:1px; color:var(--muted); margin-top:4px; }}

  .sec-title {{ font-size:11px; text-transform:uppercase; letter-spacing:1.5px; color:var(--muted); margin-bottom:12px; padding-bottom:6px; border-bottom:1px solid var(--border); }}

  .finding {{ background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); margin-bottom:10px; overflow:hidden; }}
  .finding-header {{ display:flex; justify-content:space-between; align-items:center; padding:12px 18px; cursor:pointer; gap:12px; flex-wrap:wrap; }}
  .finding-header:hover {{ background:rgba(255,255,255,.03); }}
  .fh-left {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
  .fh-right {{ display:flex; align-items:center; gap:4px; color:var(--muted); font-size:12px; white-space:nowrap; }}
  .inj-type {{ font-size:14px; }}
  .param {{ background:var(--code-bg); padding:2px 8px; border-radius:4px; font-family:var(--mono); font-size:12px; color:#b0d4ff; }}
  .loc {{ color:var(--muted); font-size:12px; }}
  .chev {{ margin-left:8px; font-size:10px; color:var(--muted); }}
  .badge {{ padding:2px 8px; border-radius:4px; font-size:10px; font-weight:700; color:#000; letter-spacing:.5px; }}

  .finding-body {{ display:none; border-top:1px solid var(--border); padding:18px; }}
  .finding-body.open {{ display:block; }}
  .fg {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; }}

  h4 {{ font-size:11px; text-transform:uppercase; letter-spacing:1px; color:var(--muted); margin:14px 0 6px; }}
  h4:first-child {{ margin-top:0; }}
  pre {{ background:var(--code-bg); border:1px solid var(--border); border-radius:4px; padding:10px 14px; font-family:var(--mono); font-size:12px; overflow-x:auto; white-space:pre-wrap; word-break:break-all; }}
  code {{ font-family:var(--mono); font-size:12px; color:#b0d4ff; }}

  .ev-table {{ width:100%; border-collapse:collapse; font-size:12px; }}
  .ev-table td {{ padding:4px 8px; border-bottom:1px solid var(--border); vertical-align:top; }}
  .ev-table .ek {{ color:var(--muted); white-space:nowrap; width:38%; }}

  .factors {{ list-style:none; font-size:13px; padding-left:4px; }}
  .factors li {{ margin-bottom:4px; }}

  .remed {{ color:var(--text); font-size:13px; line-height:1.7; }}
  .ts, .waf-note {{ font-size:11px; color:var(--muted); margin-top:10px; }}

  .extraction {{ background:rgba(91,140,255,.06); border:1px solid rgba(91,140,255,.2); border-radius:6px; padding:12px 16px; margin-top:12px; }}
  .extraction h4 {{ color:var(--accent); }}
  .extraction ul {{ list-style:none; font-size:12px; margin-top:6px; }}
  .extraction li {{ margin-bottom:4px; }}

  .no-findings {{ background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); padding:32px; text-align:center; color:var(--muted); font-size:15px; }}

  .rpt-footer {{ border-top:1px solid var(--border); padding:16px 40px; text-align:center; color:var(--muted); font-size:12px; margin-top:40px; }}

  @media(max-width:700px) {{
    .summary-grid,.exec-grid {{ grid-template-columns:repeat(2,1fr); }}
    .fg {{ grid-template-columns:1fr; }}
    .container {{ padding:16px; }}
    .fh-right {{ display:none; }}
  }}
</style>
</head>
<body>

<div class="rpt-header">
  <div>
    <h1>SQL<span>ReconX</span> <small style="font-size:13px;color:var(--muted)">v4.0.0</small></h1>
    <div style="color:var(--muted);font-size:12px;margin-top:4px">SQL Injection Assessment Report</div>
  </div>
  <div class="meta">
    <div><strong style="color:var(--text)">Target:</strong> {target}</div>
    <div><strong style="color:var(--text)">Scan ID:</strong> {scan_id[:16]}…</div>
    <div><strong style="color:var(--text)">Profile:</strong> {profile}</div>
    <div><strong style="color:var(--text)">Generated:</strong> {now}</div>
    <div><strong style="color:var(--text)">Duration:</strong> {scan_duration:.1f}s | Requests: {total_requests}</div>
  </div>
</div>

<div class="container">

  <!-- Executive Summary -->
  <div class="exec-summary">
    <h2>Executive Summary</h2>
    <div class="risk-level" style="color:{risk_color}">Overall Risk: {risk}</div>
    <div style="color:var(--muted);font-size:13px;margin-top:6px">
      {len(findings)} total {'finding' if len(findings)==1 else 'findings'} across
      {total_candidates} candidates tested.
      {confirmed} confirmed · {high_conf} high confidence · {manual_rev} needs manual review.
    </div>
    <div class="exec-grid">
      <div class="exec-stat"><div class="num" style="color:#ff4444">{critical}</div><div class="lbl">Critical</div></div>
      <div class="exec-stat"><div class="num" style="color:#ff8c42">{high}</div><div class="lbl">High</div></div>
      <div class="exec-stat"><div class="num" style="color:#f5c518">{medium}</div><div class="lbl">Medium</div></div>
      <div class="exec-stat"><div class="num" style="color:#4db8ff">{low}</div><div class="lbl">Low</div></div>
    </div>
  </div>

  <!-- Severity Summary -->
  <div class="summary-grid">
    <div class="summary-card"><div class="num" style="color:var(--text)">{len(findings)}</div><div class="lbl">Total</div></div>
    <div class="summary-card"><div class="num" style="color:#00c853">{confirmed}</div><div class="lbl">Confirmed</div></div>
    <div class="summary-card"><div class="num" style="color:#64dd17">{high_conf}</div><div class="lbl">High Conf.</div></div>
    <div class="summary-card"><div class="num" style="color:#f5c518">{medium}</div><div class="lbl">Medium</div></div>
    <div class="summary-card"><div class="num" style="color:#ff4444">{manual_rev}</div><div class="lbl">Manual Review</div></div>
  </div>

  <!-- Findings -->
  <div class="sec-title">Detailed Findings</div>
  {no_findings}
  {cards}

</div>

<div class="rpt-footer">
  SQLReconX v4.0.0 — For authorized penetration testing only — {now}
</div>

<script>
function toggle(id) {{
  const el = document.getElementById(id);
  if (el) el.classList.toggle('open');
}}
// Auto-open first finding
const first = document.querySelector('.finding-body');
if (first) first.classList.add('open');
</script>
</body>
</html>"""


class HTMLReporter:
    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def write(
        self,
        findings: List[Finding],
        target: str,
        scan_id: str,
        scan_duration: float = 0.0,
        profile: str = "conservative",
        total_requests: int = 0,
        total_candidates: int = 0,
    ) -> Path:
        html = generate_html(
            findings, target, scan_id, scan_duration,
            profile, total_requests, total_candidates,
        )
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        out = self.output_dir / f"sqlreconx_{ts}.html"
        out.write_text(html, encoding="utf-8")
        return out
