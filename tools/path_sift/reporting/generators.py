"""
reporting/generators.py – HTML/JSON/CSV/Markdown with payload history + manual repro.
v4 fixes: Markdown scoping bug, version from version.py, payload history in all formats,
manual reproduction section, why-confirmed/rejected explanations, isolated generation.
"""
import json, csv, io, datetime
from typing import List, Optional
from models.finding import Finding
from models.scan import Scan
from models.candidate import Candidate
from version import REPORT_VERSION, APP_NAME

REMEDIATION = {
    "path_traversal":       ("Validate every file path server-side. Resolve canonical path with realpath() "
                             "and verify it starts inside the expected base directory. Use indirect references "
                             "(numeric IDs) instead of raw filenames."),
    "lfi":                  ("Do not pass user-controlled values to include(), require(), or file-load "
                             "functions. Use an allowlist of permitted module/template names. Disable "
                             "allow_url_include and allow_url_fopen in PHP."),
    "arbitrary_file_read":  ("CRITICAL: Immediately restrict the parameter to a strict allowlist. Revoke and "
                             "rotate any credentials found in exposed files. Run the web process as a "
                             "least-privilege user with mandatory access controls (AppArmor/SELinux)."),
    "ssrf_metadata":        ("Block outbound requests to 169.254.169.254 at the network level. Use IMDSv2 "
                             "(AWS) which requires session tokens. Whitelist all URLs the application may fetch."),
    "path_disclosure":      ("Disable error display in production (display_errors=Off). Implement custom error "
                             "pages that do not reveal server paths or stack traces."),
}

CVSS_MAP = {
    "critical": ("9.1", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "high":     ("7.5", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "medium":   ("5.3", "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "low":      ("3.7", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
}

REDACT_SENSITIVE = ["cookie:", "authorization:", "bearer ", "session=",
                    "token=", "api_key=", "apikey=", "password="]

STATUS_ORDER = ["confirmed","high_confidence","potential","needs_manual_review","false_positive"]


def _sort(findings): return sorted(findings, key=lambda f: (
    STATUS_ORDER.index(f.status) if f.status in STATUS_ORDER else 99, -f.confidence))


def _redact(text: str) -> str:
    if not text: return text
    low = text.lower()
    for kw in REDACT_SENSITIVE:
        if kw in low:
            return "[REDACTED — contains sensitive header/cookie value]"
    return text


def _repro_url(finding: Finding) -> str:
    """Build a browser-friendly reproduction URL for GET requests."""
    if finding.http_method.upper() != "GET": return ""
    if finding.param_location != "query":     return ""
    url = finding.target_url
    sep = "&" if "?" in url else "?"
    from urllib.parse import quote
    enc = quote(finding.injected_value or "", safe="")
    return f"{url}{sep}{finding.param_name}={enc}"


def _why_section(finding: Finding) -> list[str]:
    ev = finding.evidence or {}
    lines = []
    wc = ev.get("why_confirmed", [])
    wr = ev.get("why_rejected", [])
    if wc:
        lines += wc
    else:
        # Auto-generate from available evidence
        if finding.status == "confirmed":
            lines.append(f"✓ Multi-marker file signature matched: {finding.vulnerability_type}")
            lines.append(f"✓ Evidence quality: {ev.get('quality', '?')}")
            if ev.get("confirm_matched"):
                lines.append(f"✓ {len(ev['confirm_matched'])} markers matched simultaneously")
            lines.append(f"✓ Confirmation: {finding.successful_confirmations}/{finding.confirmation_attempts} attempts")
            lines.append(f"✓ Methods passed: {', '.join(ev.get('methods_passed', ['?']))}")
            lines.append(f"✓ False-positive analysis: passed")
        elif finding.status == "high_confidence":
            lines.append(f"◉ Signature matched but quality below 'confirmed' threshold")
            lines.append(f"◉ Confidence: {finding.confidence:.0%}")
        elif finding.status == "needs_manual_review":
            lines.append("⚠ Interesting behavior detected but evidence is insufficient to auto-confirm")
    if wr:
        lines += wr
    return lines


# ── JSON ─────────────────────────────────────────────────────────────────────

def generate_json(scan: Scan, findings: List[Finding], candidates: List[Candidate]) -> str:
    def fd(f: Finding) -> dict:
        ev       = f.evidence or {}
        cvss_s, cvss_v = CVSS_MAP.get(f.severity, ("?","?"))
        repro_url = _repro_url(f)
        return {
            "id": f.id, "status": f.status, "severity": f.severity,
            "vulnerability_type": f.vulnerability_type,
            "confidence": round(f.confidence, 3),
            "file_content_quality": ev.get("quality", 0),
            "cvss": {"score": cvss_s, "vector": cvss_v},
            "target": {
                "url": f.target_url, "endpoint": f.endpoint,
                "method": f.http_method, "parameter": f.param_name,
                "location": f.param_location, "original_value": f.original_value,
            },
            "payload": {
                "raw":           f.test_payload,
                "injected_value": f.injected_value,
                "transformation": f.transformation_chain,
                "family":         ev.get("sig_id", "traversal"),
                "stage":          ev.get("stage", "?"),
            },
            "manual_reproduction": {
                "method":         f.http_method,
                "url":            f.target_url,
                "parameter":      f.param_name,
                "location":       f.param_location,
                "raw_payload":    f.test_payload,
                "encoded_payload": f.injected_value,
                "reproduction_url": repro_url,
                "response_indicator": ", ".join(ev.get("confirm_matched", ["?"])),
                "note": ("Replay this request to manually verify the finding. "
                         "Look for the matched markers in the response body."),
            },
            "confirmation": {
                "attempts":       f.confirmation_attempts,
                "successes":      f.successful_confirmations,
                "ratio":          round(f.reproducibility_ratio, 3),
                "methods_passed": ev.get("methods_passed", []),
                "methods_failed": ev.get("methods_failed", []),
            },
            "evidence": {
                "sig_id":           ev.get("sig_id",""),
                "description":      ev.get("description",""),
                "markers_matched":  ev.get("confirm_matched",[]),
                "snippet":          ev.get("best_snippet","")[:300],
                "signal_count":     ev.get("signal_count", 1),
                "signal_types":     ev.get("signal_types", []),
            },
            "why_confirmed":  _why_section(f),
            "environment":    {"waf": f.waf_detected, "platform": f.platform_inference},
            "remediation":    REMEDIATION.get(f.vulnerability_type, "Sanitize all user input."),
            "created_at":     str(f.created_at),
        }

    by_loc: dict = {}
    for c in candidates:
        by_loc[c.param_location] = by_loc.get(c.param_location, 0) + 1
    by_sev: dict = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    confirmed  = [f for f in findings if f.status == "confirmed"]
    high_conf  = [f for f in findings if f.status == "high_confidence"]
    potential  = [f for f in findings if f.status == "potential"]
    manual_rev = [f for f in findings if f.status == "needs_manual_review"]

    report = {
        f"{APP_NAME.lower()}_report": True,
        "version": REPORT_VERSION,
        "generated_at": datetime.datetime.utcnow().isoformat(),
        "scan": {
            "id": scan.id, "state": scan.state,
            "created_at": str(scan.created_at),
            "requests": scan.total_requests,
        },
        "summary": {
            "total_candidates": len(candidates),
            "total_findings":   len(findings),
            "by_status": {
                "confirmed":          len(confirmed),
                "high_confidence":    len(high_conf),
                "potential":          len(potential),
                "needs_manual_review":len(manual_rev),
            },
            "by_severity": by_sev,
            "by_location": by_loc,
        },
        "findings": {
            "confirmed":          [fd(f) for f in confirmed],
            "high_confidence":    [fd(f) for f in high_conf],
            "potential":          [fd(f) for f in potential],
            "needs_manual_review":[fd(f) for f in manual_rev],
        },
        "manual_review_queue": [
            {
                "endpoint":   f.endpoint,
                "method":     f.http_method,
                "parameter":  f.param_name,
                "location":   f.param_location,
                "confidence": f.confidence,
                "raw_payload": f.test_payload,
                "encoded_payload": f.injected_value,
                "why_interesting": f.detection_method,
                "reproduction_url": _repro_url(f),
                "recommended_steps": [
                    "Send the payload in Burp Suite with the exact encoded value shown",
                    "Check response body for the matched markers",
                    "Try the payload at different traversal depths",
                    "Verify WAF is not masking the response",
                ],
            } for f in manual_rev
        ],
    }
    return json.dumps(report, indent=2, default=str)


# ── CSV ───────────────────────────────────────────────────────────────────────

def generate_csv(findings: List[Finding]) -> str:
    out = io.StringIO()
    w   = csv.writer(out)
    w.writerow([
        "Status","Severity","CVSS","VulnType","Confidence","EvidenceQuality",
        "URL","Endpoint","Method","Parameter","Location","OriginalValue",
        "RawPayload","EncodedPayload","Transformation","PayloadFamily",
        "ReproductionURL","MarkersMatched","Signals","ReproAttempts",
        "ReproSuccesses","ReproRatio","MethodsPassed","WAF","Platform",
        "DetectionMethod","CreatedAt",
    ])
    for f in _sort(findings):
        ev     = f.evidence or {}
        cvss,_ = CVSS_MAP.get(f.severity,("?","?"))
        w.writerow([
            f.status, f.severity, cvss, f.vulnerability_type,
            f"{f.confidence:.3f}", f"{ev.get('quality',0):.3f}",
            f.target_url, f.endpoint, f.http_method,
            f.param_name, f.param_location, f.original_value,
            f.test_payload, f.injected_value,
            ",".join(f.transformation_chain or []),
            ev.get("sig_id",""),
            _repro_url(f),
            "|".join(ev.get("confirm_matched",[])),
            ev.get("signal_count","?"),
            f.confirmation_attempts, f.successful_confirmations,
            f"{f.reproducibility_ratio:.3f}",
            "|".join(ev.get("methods_passed",[])),
            f.waf_detected, f.platform_inference,
            f.detection_method, str(f.created_at),
        ])
    return out.getvalue()


# ── Markdown ──────────────────────────────────────────────────────────────────

def generate_markdown(scan: Scan, findings: List[Finding], candidates: List[Candidate]) -> str:
    """
    Fixed: no UnboundLocalError. All branches assign to 'lines' before use.
    All sections use local list accumulation then join at end.
    """
    confirmed  = [f for f in findings if f.status == "confirmed"]
    high_conf  = [f for f in findings if f.status == "high_confidence"]
    potential  = [f for f in findings if f.status == "potential"]
    manual_rev = [f for f in findings if f.status == "needs_manual_review"]

    loc_counts: dict = {}
    for c in candidates:
        loc_counts[c.param_location] = loc_counts.get(c.param_location, 0) + 1

    # Always initialise lines before any conditional logic
    lines: list[str] = [
        f"# {APP_NAME} v{REPORT_VERSION} Security Assessment Report", "",
        f"> **Generated:** {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}  ",
        f"> **Scan ID:** `{scan.id}`   **State:** {scan.state}   "
        f"**Requests:** {scan.total_requests or '?'}",
        "", "---", "", "## Executive Summary", "",
        "| Metric | Value |", "|--------|-------|",
        f"| Candidates Tested | {len(candidates)} |",
        f"| 🔴 Confirmed | **{len(confirmed)}** |",
        f"| 🟠 High Confidence | {len(high_conf)} |",
        f"| 🟡 Potential | {len(potential)} |",
        f"| 🔵 Manual Review | {len(manual_rev)} |",
        f"| Total Findings | {len(findings)} |", "",
    ]

    # Parameter location table
    if loc_counts:
        lines += ["## Parameter Locations Tested", "",
                  "| Location | Candidates |", "|----------|-----------|"]
        for loc, cnt in sorted(loc_counts.items(), key=lambda x: -x[1]):
            lines.append(f"| {loc} | {cnt} |")
        lines.append("")

    def _finding_block(f: Finding, idx: int) -> list[str]:
        ev       = f.evidence or {}
        cvss,_   = CVSS_MAP.get(f.severity, ("?","?"))
        repro    = _repro_url(f)
        markers  = ev.get("confirm_matched", [])
        why      = _why_section(f)
        block: list[str] = [
            f"### {idx}. {f.vulnerability_type.replace('_',' ').title()} — `{f.param_name}`",
            "",
            f"| Field | Value |", f"|-------|-------|",
            f"| **Status** | `{f.status}` |",
            f"| **Severity** | `{f.severity.upper()}` (CVSS {cvss}) |",
            f"| **Confidence** | `{f.confidence:.0%}` |",
            f"| **Evidence Quality** | `{ev.get('quality',0):.2f}` |",
            f"| **URL** | `{f.target_url}` |",
            f"| **Parameter** | `{f.param_name}` [{f.param_location}] |",
            f"| **Method** | `{f.http_method}` |",
            f"| **Original Value** | `{f.original_value}` |",
            "",
            "**Payload Details:**",
            "",
            f"| Field | Value |", "|-------|-------|",
            f"| Raw Payload | `{f.test_payload}` |",
            f"| Encoded Value | `{f.injected_value}` |",
            f"| Transformation | `{', '.join(f.transformation_chain or ['plain'])}` |",
            f"| Payload Family | `{ev.get('sig_id','traversal')}` |",
            "",
        ]
        if repro:
            block += ["**Reproduction URL:**", "", f"```", repro, "```", ""]
        if markers:
            block += ["**Matched Evidence Markers:**", ""]
            for m in markers[:5]:
                block.append(f"- `{m}`")
            block.append("")
        if why:
            block += ["**Why Confirmed/Rejected:**", ""]
            for w in why:
                block.append(f"{w}")
            block.append("")
        block += [
            "**Remediation:**",
            "",
            f"> {REMEDIATION.get(f.vulnerability_type,'Sanitize all user input.')}",
            "", "---", "",
        ]
        return block

    def _section(title: str, fs: list, emoji: str) -> list[str]:
        if not fs:
            return []
        sec: list[str] = [f"## {emoji} {title}", ""]
        for i, f in enumerate(fs, 1):
            sec.extend(_finding_block(f, i))
        return sec

    lines.extend(_section("Confirmed Vulnerabilities", confirmed, "🔴"))
    lines.extend(_section("High Confidence Findings",  high_conf,  "🟠"))
    lines.extend(_section("Potential Findings",        potential,  "🟡"))

    if manual_rev:
        lines += ["## 🔵 Manual Review Queue", "",
                  "Interesting behaviour was observed but could not be automatically confirmed.", ""]
        for i, f in enumerate(manual_rev, 1):
            repro = _repro_url(f)
            lines += [
                f"### {i}. `{f.param_name}` @ `{f.endpoint}`", "",
                f"- **Why interesting:** {f.detection_method}",
                f"- **Raw Payload:** `{f.test_payload}`",
                f"- **Encoded Payload:** `{f.injected_value}`",
                f"- **Confidence:** {f.confidence:.0%}",
            ]
            if repro:
                lines.append(f"- **Reproduction URL:** `{repro}`")
            lines += [
                "- **Steps to verify:**",
                "  1. Send the payload in Burp Suite or your browser",
                "  2. Check response for file content (passwd, win.ini, etc.)",
                "  3. Try related payloads at different traversal depths",
                "  4. Rule out WAF masking", "",
            ]

    if not findings:
        lines += ["## ✅ No Findings", "",
                  "No LFI or path traversal vulnerabilities were detected.", ""]

    return "\n".join(lines)


# ── HTML ──────────────────────────────────────────────────────────────────────

def generate_html(scan: Scan, findings: List[Finding], candidates: List[Candidate]) -> str:
    confirmed  = [f for f in findings if f.status == "confirmed"]
    high_conf  = [f for f in findings if f.status == "high_confidence"]
    potential  = [f for f in findings if f.status == "potential"]
    manual_rev = [f for f in findings if f.status == "needs_manual_review"]

    sev_color  = lambda s: {"critical":"#dc2626","high":"#ea580c","medium":"#d97706","low":"#65a30d"}.get(s,"#6b7280")
    badge_color= lambda s: {"confirmed":"#dc2626","high_confidence":"#ea580c","potential":"#d97706","needs_manual_review":"#7c3aed"}.get(s,"#6b7280")

    loc_counts: dict = {}
    for c in candidates:
        loc_counts[c.param_location] = loc_counts.get(c.param_location, 0) + 1

    def _card(f: Finding) -> str:
        ev       = f.evidence or {}
        color    = sev_color(f.severity)
        badge    = badge_color(f.status)
        cvss,_   = CVSS_MAP.get(f.severity, ("?","?"))
        repro    = _repro_url(f)
        markers  = ev.get("confirm_matched", [])
        why      = _why_section(f)
        snippet  = str(ev.get("best_snippet",""))[:500].replace("<","&lt;").replace(">","&gt;")
        ev_json  = json.dumps({k:v for k,v in ev.items() if k != "best_snippet"},
                               indent=2, default=str)[:3000]
        why_html = "".join(f"<li>{w}</li>" for w in why)
        mkr_html = "".join(f"<li><code>{m[:120]}</code></li>" for m in markers[:8])
        repro_html = (f'<tr><td>Reproduction&nbsp;URL</td>'
                      f'<td><code style="word-break:break-all">{repro}</code></td></tr>'
                      if repro else "")
        return f"""
<div class="card" id="{f.id}">
  <div class="card-hdr" style="border-left:5px solid {color}">
    <span class="badge" style="background:{badge}">{f.status.replace('_',' ').upper()}</span>
    <span class="sev" style="background:{color}">{f.severity.upper()} · CVSS {cvss}</span>
    <strong>{f.vulnerability_type.replace('_',' ').title()}</strong> — <code>{f.param_name}</code>
    <span class="loc">[{f.param_location}]</span>
  </div>
  <table class="dtab">
    <tr><td>URL</td><td><code style="word-break:break-all">{f.target_url}</code></td></tr>
    <tr><td>Original&nbsp;Value</td><td><code>{f.original_value}</code></td></tr>
    <tr><td>Raw&nbsp;Payload</td><td><code>{f.test_payload}</code></td></tr>
    <tr><td>Encoded&nbsp;Value</td><td><code>{f.injected_value}</code></td></tr>
    <tr><td>Transform</td><td><code>{', '.join(f.transformation_chain or ['plain'])}</code></td></tr>
    <tr><td>Confidence</td><td>{f.confidence:.0%}</td></tr>
    <tr><td>Evidence&nbsp;Quality</td><td>{ev.get('quality',0):.2f}</td></tr>
    <tr><td>Reproducibility</td><td>{f.successful_confirmations}/{f.confirmation_attempts} ({f.reproducibility_ratio:.0%})</td></tr>
    <tr><td>Platform</td><td>{f.platform_inference}</td></tr>
    <tr><td>WAF</td><td>{f.waf_detected}</td></tr>
    {repro_html}
  </table>
  {"" if not why_html else f'<div class="why-section"><strong>Why Confirmed:</strong><ul>{why_html}</ul></div>'}
  {"" if not mkr_html else f'<div class="markers"><strong>Matched Markers:</strong><ul>{mkr_html}</ul></div>'}
  {"" if not snippet else f'<div class="snippet"><strong>Evidence Snippet:</strong><pre>{snippet}</pre></div>'}
  <div class="rem">💊 <strong>Remediation:</strong> {REMEDIATION.get(f.vulnerability_type,"Sanitize all user input.")}</div>
  <details><summary>Full evidence JSON</summary><pre class="ev-json">{ev_json}</pre></details>
</div>"""

    def _section(title, fs, color):
        if not fs: return ""
        cards = "\n".join(_card(f) for f in fs)
        return f'<section><h2 style="color:{color}">{title} <span class="cnt">({len(fs)})</span></h2>{cards}</section>'

    loc_bars = "".join(
        f'<div class="loc-row"><span>{loc}</span>'
        f'<div class="bar"><div class="fill" style="width:{min(100,cnt*4)}%">{cnt}</div></div></div>'
        for loc, cnt in sorted(loc_counts.items(), key=lambda x: -x[1])
    )
    body = (
        _section("🔴 Confirmed Vulnerabilities", confirmed, "#dc2626") +
        _section("🟠 High Confidence",           high_conf,  "#ea580c") +
        _section("🟡 Potential Findings",        potential,  "#d97706") +
        _section("🔵 Manual Review Queue",       manual_rev, "#7c3aed")
    )
    ts = datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{APP_NAME} Report — {scan.id[:8]}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:2rem}}
h1{{color:#38bdf8;font-size:1.8rem;margin-bottom:.3rem}}
.meta{{color:#94a3b8;font-size:.875rem;margin-bottom:2rem}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:1rem;margin:1.5rem 0 2.5rem}}
.stat{{background:#1e293b;border-radius:10px;padding:1.2rem;text-align:center}}
.stat-n{{font-size:2.2rem;font-weight:700}} .stat-l{{font-size:.78rem;color:#94a3b8;margin-top:.3rem}}
section{{margin-bottom:1.5rem}} h2{{margin:2rem 0 1rem;font-size:1.2rem}}
.cnt{{color:#94a3b8;font-weight:400}}
.card{{background:#1e293b;border-radius:8px;margin:.8rem 0;overflow:hidden}}
.card-hdr{{padding:.9rem 1.1rem;background:#0f172a;display:flex;align-items:center;gap:.5rem;flex-wrap:wrap}}
.badge{{color:#fff;padding:.2rem .55rem;border-radius:4px;font-size:.7rem;font-weight:700;white-space:nowrap}}
.sev{{color:#fff;padding:.2rem .55rem;border-radius:4px;font-size:.7rem;white-space:nowrap}}
.loc{{color:#94a3b8;font-size:.8rem}}
.dtab{{width:100%;border-collapse:collapse;font-size:.84rem}}
.dtab td{{padding:.45rem 1.1rem;border-bottom:1px solid #0f172a}}
.dtab td:first-child{{color:#94a3b8;width:135px;white-space:nowrap}}
code{{background:#0f172a;padding:.1rem .35rem;border-radius:3px;font-size:.82rem;word-break:break-all}}
.snippet{{padding:.7rem 1.1rem;background:#0c1a2e}}
.snippet pre{{font-size:.75rem;color:#86efac;white-space:pre-wrap;word-break:break-all;max-height:180px;overflow-y:auto}}
.why-section,.markers{{padding:.6rem 1.1rem;background:#0f2137;font-size:.84rem}}
.why-section ul,.markers ul{{padding-left:1.2rem;margin-top:.4rem}}
.why-section li{{color:#86efac;margin:.2rem 0}} .markers li{{color:#93c5fd;margin:.15rem 0}}
.rem{{padding:.7rem 1.1rem;background:#172554;font-size:.84rem;color:#93c5fd}}
details{{padding:.7rem 1.1rem}} summary{{cursor:pointer;color:#64748b;font-size:.82rem;margin-bottom:.4rem}}
.ev-json{{background:#0f172a;padding:.8rem;border-radius:5px;font-size:.72rem;overflow-x:auto;color:#a3e635;white-space:pre-wrap;word-break:break-all;max-height:260px;overflow-y:auto}}
.loc-row{{display:flex;align-items:center;gap:.8rem;margin:.3rem 0;font-size:.82rem}}
.loc-row span{{width:80px;color:#94a3b8;text-align:right}}
.bar{{flex:1;background:#1e293b;border-radius:4px;height:18px;overflow:hidden}}
.fill{{background:#2563eb;height:100%;display:flex;align-items:center;padding-left:.4rem;color:#fff;font-size:.72rem}}
.no-find{{background:#1e293b;border-radius:8px;padding:2rem;text-align:center;color:#4ade80;margin:1rem 0}}
</style></head><body>
<h1>🔍 {APP_NAME} v{REPORT_VERSION} Security Report</h1>
<div class="meta">Scan <code>{scan.id}</code> · {scan.state} · {ts} · {scan.total_requests or '?'} requests</div>
<div class="grid">
  <div class="stat"><div class="stat-n" style="color:#38bdf8">{len(candidates)}</div><div class="stat-l">Candidates</div></div>
  <div class="stat"><div class="stat-n" style="color:#dc2626">{len(confirmed)}</div><div class="stat-l">Confirmed</div></div>
  <div class="stat"><div class="stat-n" style="color:#ea580c">{len(high_conf)}</div><div class="stat-l">High Conf.</div></div>
  <div class="stat"><div class="stat-n" style="color:#d97706">{len(potential)}</div><div class="stat-l">Potential</div></div>
  <div class="stat"><div class="stat-n" style="color:#7c3aed">{len(manual_rev)}</div><div class="stat-l">Manual Review</div></div>
  <div class="stat"><div class="stat-n" style="color:#94a3b8">{len(findings)}</div><div class="stat-l">Total</div></div>
</div>
{"" if not loc_counts else f'<div style="background:#1e293b;border-radius:8px;padding:1rem 1.2rem;margin-bottom:1.5rem"><h3 style="color:#94a3b8;font-size:.85rem;margin-bottom:.8rem">PARAMETER LOCATIONS</h3>{loc_bars}</div>'}
{"" if findings else '<div class="no-find">✅ No vulnerabilities detected.</div>'}
{body}
</body></html>"""


# ── Isolated generation (scan never fails due to report error) ────────────────

def safe_generate(fmt: str, scan: Scan, findings: list, candidates: list) -> tuple[str, Optional[str]]:
    """
    Generate one report format. Returns (content, None) on success or
    ("", error_message) on failure — never raises.
    """
    generators = {
        "html":     generate_html,
        "json":     generate_json,
        "csv":      lambda s,f,c: generate_csv(f),
        "markdown": generate_markdown,
    }
    gen = generators.get(fmt)
    if not gen:
        return "", f"Unknown format: {fmt}"
    try:
        return gen(scan, findings, candidates), None
    except Exception as exc:
        import traceback
        return "", f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
