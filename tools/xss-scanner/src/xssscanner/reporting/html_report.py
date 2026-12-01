"""Self-contained HTML "attack dashboard" report.

This module did not exist in the original tool — the README promised
"HTML/Markdown reports" under Project Status as "Planned" and the
`reporting/` package referenced in the architecture diagram was never
created. This is that missing piece.

Design goals:
  - Single portable HTML file (no CDN/JS framework dependency) so a report
    can be handed to a client or attached to a bug bounty submission and
    opened offline.
  - Every piece of dynamic content (payloads, URLs, evidence, headers) is
    passed through html.escape() before being interpolated — a report tool
    that lets a captured XSS payload actually execute *inside the report*
    would be an embarrassing bug in a tool whose entire job is XSS
    detection.
  - Screenshots are embedded as base64 data URIs so the HTML file stays
    single-file/portable.
"""
import base64
import html
import json
from datetime import datetime
from pathlib import Path
from typing import List

from ..core.models import TestCase, FindingState
from ..core.repro import build_curl
from ..intelligence.scoring import ConfidenceScorer

_STATE_STYLE = {
    FindingState.CONFIRMED.value: ("Confirmed XSS", "#ff3b5c", "critical"),
    FindingState.BROWSER_VALIDATED.value: ("Browser Validated", "#ff3b5c", "critical"),
    FindingState.POTENTIAL_XSS.value: ("Potential XSS", "#ff9f43", "high"),
    FindingState.NEEDS_MANUAL_REVIEW.value: ("Needs Manual Review", "#ffd23f", "medium"),
    FindingState.BLOCKED.value: ("Blocked (WAF)", "#a374ff", "blocked"),
    FindingState.UNSTABLE.value: ("Unstable Endpoint", "#8a94a6", "info"),
    FindingState.FALSE_POSITIVE.value: ("False Positive", "#4ade80", "clean"),
    FindingState.REFLECTION_FOUND.value: ("Reflection Only", "#8a94a6", "info"),
    FindingState.CONTEXT_IDENTIFIED.value: ("Context Identified", "#8a94a6", "info"),
    FindingState.PAYLOAD_SELECTED.value: ("Payload Selected", "#8a94a6", "info"),
}

_ORDER = [
    FindingState.CONFIRMED.value,
    FindingState.BROWSER_VALIDATED.value,
    FindingState.POTENTIAL_XSS.value,
    FindingState.NEEDS_MANUAL_REVIEW.value,
    FindingState.BLOCKED.value,
    FindingState.UNSTABLE.value,
    FindingState.REFLECTION_FOUND.value,
    FindingState.CONTEXT_IDENTIFIED.value,
    FindingState.PAYLOAD_SELECTED.value,
    FindingState.FALSE_POSITIVE.value,
]


def _esc(v) -> str:
    return html.escape(str(v), quote=True)


def _embed_screenshot(path: str | None) -> str | None:
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        return None
    try:
        data = base64.b64encode(p.read_bytes()).decode("ascii")
        return f"data:image/png;base64,{data}"
    except OSError:
        return None


def generate(test_cases: List[TestCase], scan_id: str, started_at: datetime,
             finished_at: datetime | None, tool_version: str = "0.2.0") -> str:
    scorer = ConfidenceScorer()
    finished_at = finished_at or datetime.utcnow()
    duration = (finished_at - started_at).total_seconds() if started_at else 0

    counts = {}
    for tc in test_cases:
        counts[tc.state.value] = counts.get(tc.state.value, 0) + 1
    total = len(test_cases)
    critical = counts.get(FindingState.CONFIRMED.value, 0) + counts.get(FindingState.BROWSER_VALIDATED.value, 0)
    high = counts.get(FindingState.POTENTIAL_XSS.value, 0)
    review = counts.get(FindingState.NEEDS_MANUAL_REVIEW.value, 0)
    blocked = counts.get(FindingState.BLOCKED.value, 0)
    clean = counts.get(FindingState.FALSE_POSITIVE.value, 0)

    urls_tested = len({tc.target.url for tc in test_cases})

    donut_svg = _donut_chart(counts, total)
    rows_html = "\n".join(_finding_row(tc, scorer) for tc in sorted(
        test_cases, key=lambda t: _ORDER.index(t.state.value) if t.state.value in _ORDER else 99
    ))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>XSS Scan Report — {_esc(scan_id)}</title>
<style>
{_CSS}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <div class="hero-left">
      <div class="brand">XSS SCANNER <span class="brand-version">v{_esc(tool_version)}</span></div>
      <h1>Attack Surface Report</h1>
      <div class="meta-row">
        <span class="meta-chip">Scan ID: <code>{_esc(scan_id)}</code></span>
        <span class="meta-chip">Targets: <strong>{urls_tested}</strong></span>
        <span class="meta-chip">Parameters tested: <strong>{total}</strong></span>
        <span class="meta-chip">Duration: <strong>{duration:.1f}s</strong></span>
      </div>
      <div class="disclaimer">For authorized security testing only. Distribute only to parties covered by testing authorization.</div>
    </div>
    <div class="hero-right">{donut_svg}</div>
  </header>

  <section class="cards">
    <div class="card critical"><div class="card-value">{critical}</div><div class="card-label">Confirmed / Browser-Validated</div></div>
    <div class="card high"><div class="card-value">{high}</div><div class="card-label">Potential XSS</div></div>
    <div class="card medium"><div class="card-value">{review}</div><div class="card-label">Needs Manual Review</div></div>
    <div class="card blocked"><div class="card-value">{blocked}</div><div class="card-label">Blocked by WAF</div></div>
    <div class="card clean"><div class="card-value">{clean}</div><div class="card-label">False Positive / Clean</div></div>
  </section>

  <section class="filters">
    <input id="searchBox" type="text" placeholder="Filter by URL or parameter..." oninput="filterRows()">
    <div class="filter-pills" id="filterPills">
      <button class="pill active" data-filter="all" onclick="setFilter('all', this)">All ({total})</button>
      <button class="pill" data-filter="critical" onclick="setFilter('critical', this)">Critical ({critical})</button>
      <button class="pill" data-filter="high" onclick="setFilter('high', this)">Potential ({high})</button>
      <button class="pill" data-filter="medium" onclick="setFilter('medium', this)">Review ({review})</button>
      <button class="pill" data-filter="blocked" onclick="setFilter('blocked', this)">Blocked ({blocked})</button>
    </div>
  </section>

  <section class="findings" id="findingsList">
    {rows_html if rows_html.strip() else '<div class="empty">No test cases in this scan.</div>'}
  </section>

  <footer>
    Generated by xss-scanner — reflection ≠ XSS. Every finding below should still be manually verified before reporting to a program.
  </footer>
</div>

<script>
{_JS}
</script>
</body>
</html>"""


def _finding_row(tc: TestCase, scorer: ConfidenceScorer) -> str:
    label, color, severity = _STATE_STYLE.get(tc.state.value, ("Unknown", "#8a94a6", "info"))
    evidence_pretty = _esc(json.dumps(tc.evidence, indent=2, default=str))

    payloads_tried = "".join(f'<li><code>{_esc(p)}</code></li>' for p in tc.payloads_tried) or "<li><em>none</em></li>"
    delivered = tc.evidence.get("all_delivered_payloads", [])
    delivered_count = tc.evidence.get("payloads_delivered_count", len(delivered))
    delivered_html = "".join(f'<li><code>{_esc(p)}</code></li>' for p in delivered) or "<li><em>none</em></li>"

    score_rows = "".join(
        f'<tr><td>{_esc(r["evidence"])}</td><td class="{"pos" if r["weight"] > 0 else "neg"}">{r["weight"]:+d}</td></tr>'
        for r in scorer.explain(tc)
    ) or '<tr><td colspan="2"><em>no scored evidence</em></td></tr>'

    screenshot_html = ""
    embedded = _embed_screenshot(tc.screenshot_path)
    if embedded:
        screenshot_html = (f'<div class="screenshot"><div class="detail-label">Execution screenshot</div>'
                           f'<img src="{embedded}" alt="XSS execution proof for test case {tc.id}"></div>')

    curl_html = ""
    curl = build_curl(tc)
    if curl:
        curl_html = (f'<div class="detail-block"><div class="detail-label">Reproduction command</div>'
                     f'<pre class="code-block">{_esc(curl)}</pre></div>')

    context_str = tc.context or "unknown"
    cd = tc.context_detail if isinstance(tc.context_detail, dict) else {}
    quote = cd.get("quote_char")
    tag = cd.get("tag")
    attr = cd.get("attribute")
    context_detail_bits = " · ".join(b for b in [
        f"tag=&lt;{_esc(tag)}&gt;" if tag else "",
        f"attribute={_esc(attr)}" if attr else "",
        f"quote={_esc(quote)}" if quote else "",
    ] if b)

    # Transformation summary
    transform_html = ""
    ts = cd.get("transformation_summary", "")
    transforms = tc.evidence.get("transformations", [])
    if ts or transforms:
        kinds = ", ".join(_esc(t["kind"]) for t in transforms) if transforms else "none detected"
        viable = tc.evidence.get("viable_contexts", [])
        viable_str = ", ".join(viable) if viable else ("all blocked" if transforms else "not analyzed")
        transform_html = f'''<div class="detail-block">
          <div class="detail-label">Server transformations</div>
          <div><strong>Applied:</strong> {kinds}</div>
          <div><strong>Viable injection contexts:</strong> {viable_str}</div>
          {f'<div class="technique">{_esc(ts)}</div>' if ts else ""}
        </div>'''

    # CSP analysis
    csp_html = ""
    if tc.evidence.get("csp_present"):
        csp_issues = tc.evidence.get("csp_issues", [])
        csp_strengths = tc.evidence.get("csp_strengths", [])
        csp_note = tc.evidence.get("csp_note", "")
        csp_raw = cd.get("csp_raw", "")
        issues_html = "".join(f'<li class="csp-issue">{_esc(i)}</li>' for i in csp_issues) or "<li>None detected</li>"
        strengths_html = "".join(f'<li class="csp-strength">{_esc(s)}</li>' for s in csp_strengths) or "<li>None detected</li>"
        csp_html = f'''<div class="detail-block">
          <div class="detail-label">CSP Analysis</div>
          {f'<div class="technique">{_esc(csp_note)}</div>' if csp_note else ""}
          <div style="margin-top:8px"><strong>Weaknesses ({len(csp_issues)}):</strong><ul class="payload-list">{issues_html}</ul></div>
          <div><strong>Strengths ({len(csp_strengths)}):</strong><ul class="payload-list">{strengths_html}</ul></div>
          {f'<details><summary style="cursor:pointer;color:#6b7688;font-size:11px">Raw CSP header</summary><pre class="code-block" style="margin-top:6px">{_esc(csp_raw)}</pre></details>' if csp_raw else ""}
        </div>'''
    elif tc.evidence.get("csp_present") is False:
        csp_html = '<div class="detail-block"><div class="detail-label">CSP</div><div style="color:#ff9f43">No Content-Security-Policy header — no browser-level XSS mitigation</div></div>'

    # WAF signal
    waf_html = ""
    waf_name = tc.evidence.get("waf_detected")
    waf_reason = tc.evidence.get("waf_reason", "")
    if waf_name:
        waf_html = (f'<div class="detail-block"><div class="detail-label">WAF / Security Control</div>'
                    f'<div style="color:#a374ff">⚠ {_esc(waf_name)} detected'
                    f'{f" ({_esc(waf_reason)})" if waf_reason else ""}'
                    f' — confidence score penalized</div></div>')

    # Param intelligence
    role = getattr(tc, "param_role", None) or tc.evidence.get("param_role", "unknown")
    priority = getattr(tc, "priority", 50)
    param_html = (f'<div><strong>Role:</strong> {_esc(role)} (priority {priority}/100)</div>'
                  f'<div><strong>Method:</strong> {_esc(tc.target.method)} · '
                  f'<strong>Location:</strong> {_esc(tc.location.value if hasattr(tc.location, "value") else tc.location)}</div>'
                  f'<div><strong>Context:</strong> {_esc(context_str)}'
                  f'{" (" + context_detail_bits + ")" if context_detail_bits else ""}</div>')

    return f"""
    <details class="finding sev-{severity}" data-severity="{severity}" data-search="{_esc((tc.target.url + ' ' + tc.parameter).lower())}">
      <summary>
        <span class="badge" style="background:{color}22;color:{color};border-color:{color}66">{_esc(label)}</span>
        <span class="finding-url">{_esc(tc.target.url)}</span>
        <span class="finding-param">param: <code>{_esc(tc.parameter)}</code></span>
        <span class="finding-context">{_esc(context_str)}</span>
        <span class="finding-score" style="color:{color}">{tc.confidence_score}/100</span>
        {f'<span class="badge" style="background:#a374ff22;color:#a374ff;border-color:#a374ff66">WAF</span>' if waf_name else ""}
        {f'<span class="badge" style="background:#00b4d822;color:#00b4d8;border-color:#00b4d866">CSP</span>' if tc.evidence.get("csp_present") else ""}
      </summary>
      <div class="finding-body">
        <div class="detail-grid">
          <div class="detail-block">
            <div class="detail-label">Target &amp; Parameter</div>
            {param_html}
          </div>
          <div class="detail-block">
            <div class="detail-label">Confidence breakdown</div>
            <table class="score-table"><tbody>{score_rows}</tbody></table>
          </div>
        </div>
        {waf_html}
        {csp_html}
        {transform_html}
        <div class="detail-block">
          <div class="detail-label">Best payload (used for browser validation)</div>
          <pre class="code-block">{_esc(tc.payload_used) if tc.payload_used else '<em>none survived breakout confirmation</em>'}</pre>
          {f'<div class="technique">Technique: {_esc(tc.payload_technique)}</div>' if tc.payload_technique else ""}
        </div>
        <div class="detail-grid">
          <div class="detail-block">
            <div class="detail-label">All delivered payloads ({delivered_count})</div>
            <ul class="payload-list">{delivered_html}</ul>
          </div>
          <div class="detail-block">
            <div class="detail-label">All payloads attempted ({len(tc.payloads_tried)})</div>
            <ul class="payload-list">{payloads_tried}</ul>
          </div>
        </div>
        {curl_html}
        {screenshot_html}
        <div class="detail-block">
          <div class="detail-label">Raw evidence</div>
          <pre class="code-block evidence">{evidence_pretty}</pre>
        </div>
      </div>
    </details>"""


def _donut_chart(counts: dict, total: int) -> str:
    if total == 0:
        return '<svg viewBox="0 0 120 120" class="donut"><circle cx="60" cy="60" r="50" fill="none" stroke="#2a3441" stroke-width="14"/></svg>'
    order = [
        (FindingState.CONFIRMED.value, "#ff3b5c"),
        (FindingState.BROWSER_VALIDATED.value, "#ff3b5c"),
        (FindingState.POTENTIAL_XSS.value, "#ff9f43"),
        (FindingState.NEEDS_MANUAL_REVIEW.value, "#ffd23f"),
        (FindingState.BLOCKED.value, "#a374ff"),
        (FindingState.UNSTABLE.value, "#8a94a6"),
    ]
    remaining = total - sum(counts.get(k, 0) for k, _ in order)
    segments = [(counts.get(k, 0), c) for k, c in order]
    segments.append((max(0, remaining), "#4ade80"))  # clean / everything else

    circumference = 2 * 3.14159265 * 50
    offset = 0
    circles = []
    for value, color in segments:
        if value <= 0:
            continue
        frac = value / total
        length = frac * circumference
        circles.append(
            f'<circle cx="60" cy="60" r="50" fill="none" stroke="{color}" stroke-width="14" '
            f'stroke-dasharray="{length:.2f} {circumference:.2f}" stroke-dashoffset="{-offset:.2f}" '
            f'transform="rotate(-90 60 60)" />'
        )
        offset += length
    return f'''<svg viewBox="0 0 120 120" class="donut">
      {"".join(circles)}
      <text x="60" y="55" text-anchor="middle" class="donut-total">{total}</text>
      <text x="60" y="72" text-anchor="middle" class="donut-label">tested</text>
    </svg>'''


_CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body {
  margin: 0; background: #0a0e14; color: #d7dee8;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
}
.wrap { max-width: 1100px; margin: 0 auto; padding: 32px 20px 60px; }
.hero { display: flex; justify-content: space-between; align-items: center; gap: 24px;
  background: linear-gradient(135deg, #121826, #0d1119); border: 1px solid #202838;
  border-radius: 16px; padding: 28px 32px; margin-bottom: 24px; }
.brand { color: #4ade80; letter-spacing: 2px; font-size: 12px; font-weight: 700; }
.brand-version { color: #56637a; font-weight: 400; }
.hero h1 { margin: 6px 0 14px; font-size: 28px; }
.meta-row { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 10px; }
.meta-chip { background: #161d2b; border: 1px solid #232d40; border-radius: 999px; padding: 6px 14px; font-size: 13px; color: #9aa7bd; }
.meta-chip code { color: #d7dee8; }
.disclaimer { font-size: 12px; color: #6b7688; margin-top: 6px; }
.donut { width: 130px; height: 130px; flex-shrink: 0; }
.donut-total { fill: #fff; font-size: 26px; font-weight: 700; }
.donut-label { fill: #6b7688; font-size: 10px; text-transform: uppercase; letter-spacing: 1px; }
.cards { display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 24px; }
.card { background: #121826; border: 1px solid #202838; border-radius: 12px; padding: 18px; text-align: center; border-top: 3px solid transparent; }
.card.critical { border-top-color: #ff3b5c; } .card.high { border-top-color: #ff9f43; }
.card.medium { border-top-color: #ffd23f; } .card.blocked { border-top-color: #a374ff; }
.card.clean { border-top-color: #4ade80; }
.card-value { font-size: 30px; font-weight: 800; }
.card-label { font-size: 12px; color: #8a94a6; margin-top: 4px; }
.filters { display: flex; gap: 14px; align-items: center; margin-bottom: 16px; flex-wrap: wrap; }
#searchBox { flex: 1; min-width: 220px; background: #121826; border: 1px solid #232d40; border-radius: 8px;
  padding: 10px 14px; color: #d7dee8; font-size: 14px; }
.filter-pills { display: flex; gap: 8px; flex-wrap: wrap; }
.pill { background: #121826; border: 1px solid #232d40; color: #9aa7bd; border-radius: 999px;
  padding: 7px 14px; font-size: 12px; cursor: pointer; }
.pill.active { background: #1c2536; color: #4ade80; border-color: #4ade8066; }
.findings { display: flex; flex-direction: column; gap: 10px; }
.finding { background: #121826; border: 1px solid #202838; border-radius: 10px; overflow: hidden; }
.finding summary { list-style: none; cursor: pointer; padding: 14px 18px; display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.finding summary::-webkit-details-marker { display: none; }
.badge { font-size: 11px; font-weight: 700; padding: 4px 10px; border-radius: 6px; border: 1px solid; white-space: nowrap; }
.finding-url { font-size: 13px; color: #d7dee8; word-break: break-all; }
.finding-param, .finding-context { font-size: 12px; color: #8a94a6; }
.finding-param code { color: #b8c2d4; }
.finding-score { margin-left: auto; font-weight: 800; font-size: 14px; }
.finding-body { padding: 4px 18px 20px; border-top: 1px solid #1a2231; }
.detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin: 14px 0; }
.detail-block { margin: 14px 0; }
.detail-label { font-size: 11px; text-transform: uppercase; letter-spacing: 1px; color: #6b7688; margin-bottom: 6px; font-weight: 700; }
.code-block { background: #0a0e14; border: 1px solid #1e2735; border-radius: 8px; padding: 12px 14px;
  font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace; font-size: 12.5px;
  color: #e2c08d; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
.code-block.evidence { color: #8ecae6; max-height: 320px; overflow-y: auto; }
.payload-list { margin: 0; padding-left: 18px; font-size: 12.5px; color: #9aa7bd; }
.payload-list code { color: #e2c08d; }
.technique { font-size: 12px; color: #6b7688; margin-top: 6px; }
.score-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.score-table td { padding: 4px 0; border-bottom: 1px solid #1a2231; color: #9aa7bd; }
.score-table td.pos { color: #4ade80; text-align: right; font-weight: 700; }
.score-table td.neg { color: #ff3b5c; text-align: right; font-weight: 700; }
.screenshot img { max-width: 100%; border-radius: 8px; border: 1px solid #232d40; }
.empty { text-align: center; padding: 60px 0; color: #6b7688; }
.csp-issue { color: #ff9f43; }
.csp-strength { color: #4ade80; }
footer { text-align: center; color: #4a5468; font-size: 12px; margin-top: 40px; }
@media (max-width: 800px) {
  .cards { grid-template-columns: repeat(2, 1fr); }
  .detail-grid { grid-template-columns: 1fr; }
  .hero { flex-direction: column; align-items: flex-start; }
}
"""

_JS = """
let currentFilter = 'all';
function setFilter(f, el) {
  currentFilter = f;
  document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
  el.classList.add('active');
  applyFilters();
}
function filterRows() { applyFilters(); }
function applyFilters() {
  const q = document.getElementById('searchBox').value.toLowerCase();
  document.querySelectorAll('.finding').forEach(f => {
    const sevOk = currentFilter === 'all' || f.dataset.severity === currentFilter;
    const searchOk = !q || f.dataset.search.includes(q);
    f.style.display = (sevOk && searchOk) ? '' : 'none';
  });
}
"""
