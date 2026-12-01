"""Markdown report — formatted close to what most bug bounty platforms
expect in a submission (summary, steps to reproduce, impact, evidence).

v0.4.0: upgraded to include transformation analysis, CSP analysis,
framework detection, DOM source/sink findings, param_role, and all
delivered payloads (not just the single best one).
"""
from datetime import datetime
from typing import List

from ..core.models import TestCase, FindingState
from ..core.repro import build_curl

_REPORTABLE = (
    FindingState.CONFIRMED, FindingState.BROWSER_VALIDATED, FindingState.POTENTIAL_XSS,
    FindingState.NEEDS_MANUAL_REVIEW, FindingState.BLOCKED,
)

_SEVERITY_MAP = {
    FindingState.CONFIRMED.value:         "Critical",
    FindingState.BROWSER_VALIDATED.value: "Critical",
    FindingState.POTENTIAL_XSS.value:     "High",
    FindingState.NEEDS_MANUAL_REVIEW.value: "Medium (needs manual verification)",
    FindingState.BLOCKED.value:           "Info (WAF/security control blocked)",
}


def generate(test_cases: List[TestCase], scan_id: str, started_at: datetime,
             finished_at: datetime | None = None) -> str:
    reportable = [tc for tc in test_cases if tc.state in _REPORTABLE]
    lines = [
        f"# XSS Scan Report — {scan_id}",
        "",
        f"- **Started:** {started_at.isoformat() if started_at else 'n/a'}",
        f"- **Finished:** {finished_at.isoformat() if finished_at else 'n/a'}",
        f"- **Targets tested:** {len({tc.target.url for tc in test_cases})}",
        f"- **Parameters tested:** {len(test_cases)}",
        f"- **Total payloads fired:** {sum(len(tc.payloads_tried) for tc in test_cases)}",
        f"- **Reportable findings:** {len(reportable)}",
        "",
        "> **Authorized use only.** Every finding below still needs manual verification "
        "before submission to a bug bounty program.",
        "",
        "---",
        "",
    ]

    if not reportable:
        lines.append(
            "No reportable findings — all tested parameters came back clean or false-positive."
        )
        return "\n".join(lines)

    # Executive summary
    confirmed = sum(1 for tc in reportable if tc.state in
                    (FindingState.CONFIRMED, FindingState.BROWSER_VALIDATED))
    potential = sum(1 for tc in reportable if tc.state == FindingState.POTENTIAL_XSS)
    lines += [
        "## Executive Summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
        f"| Critical (browser-confirmed) | {confirmed} |",
        f"| High (payload delivered, unconfirmed in browser) | {potential} |",
        f"| Needs manual review | {sum(1 for tc in reportable if tc.state == FindingState.NEEDS_MANUAL_REVIEW)} |",
        f"| Blocked by WAF/control | {sum(1 for tc in reportable if tc.state == FindingState.BLOCKED)} |",
        "",
        "---",
        "",
    ]

    # Per-finding detail
    for i, tc in enumerate(sorted(reportable, key=lambda t: -t.confidence_score), 1):
        severity = _SEVERITY_MAP.get(tc.state.value, "Unknown")
        curl = build_curl(tc)
        delivered = tc.evidence.get("all_delivered_payloads", [])
        delivered_count = tc.evidence.get("payloads_delivered_count", len(delivered))

        lines += [
            f"## Finding {i}: Reflected XSS — `{tc.parameter}` ({tc.context or 'unknown context'})",
            "",
            "| Field | Value |",
            "|-------|-------|",
            f"| **URL** | `{tc.target.url}` |",
            f"| **Parameter** | `{tc.parameter}` |",
            f"| **Location** | {tc.location.value if hasattr(tc.location, 'value') else tc.location} |",
            f"| **Parameter role** | {tc.param_role or 'unknown'} (priority {tc.priority}/100) |",
            f"| **Severity** | {severity} |",
            f"| **Confidence** | {tc.confidence_score}/100 |",
            f"| **Context** | {tc.context or 'unknown'} |",
            f"| **HTTP method** | {tc.target.method} |",
            "",
        ]

        # Confidence breakdown
        from ..intelligence.scoring import ConfidenceScorer
        breakdown = ConfidenceScorer().explain(tc)
        if breakdown:
            lines += ["### Confidence Breakdown", ""]
            for row in breakdown:
                sign = "+" if row["weight"] > 0 else ""
                lines.append(f"- `{sign}{row['weight']:+d}` {row['evidence']}")
            lines.append(f"\n**Total: {tc.confidence_score}/100**")
            lines.append("")

        # Steps to reproduce
        lines += [
            "### Steps to Reproduce",
            "",
            f"1. Send the following request to `{tc.target.url}`",
            "2. Observe the payload in the response" + (
                " and JavaScript execution in a browser"
                if tc.evidence.get("browser_execution") else ""
            ),
            "",
        ]
        if curl:
            lines += ["**Reproduction command:**", "```bash", curl, "```", ""]

        # Best payload
        if tc.payload_used:
            lines += [
                "### Best Payload",
                "",
                "```",
                tc.payload_used,
                "```",
            ]
            if tc.payload_technique:
                lines.append(f"*Technique: {tc.payload_technique}*")
            lines.append("")

        # All delivered payloads
        if delivered:
            lines += [
                f"### All Delivered Payloads ({delivered_count})",
                "",
                "These payloads all survived server-side filtering unescaped:",
                "",
            ]
            for p in delivered[:20]:
                lines.append(f"- `{p}`")
            if len(delivered) > 20:
                lines.append(f"- *(and {len(delivered) - 20} more)*")
            lines.append("")

        # All payloads attempted
        if tc.payloads_tried:
            lines += [
                "<details>",
                f"<summary>All payloads attempted ({len(tc.payloads_tried)})</summary>",
                "",
            ]
            for p in tc.payloads_tried:
                lines.append(f"- `{p}`")
            lines += ["", "</details>", ""]

        # Transformation analysis
        transforms = tc.evidence.get("transformations", [])
        ts = tc.context_detail.get("transformation_summary", "") if isinstance(tc.context_detail, dict) else ""
        if transforms or ts:
            lines += ["### Server-Side Transformation", ""]
            if ts:
                lines.append(ts)
            if transforms:
                kinds = ", ".join(t["kind"] for t in transforms)
                lines.append(f"**Transforms applied:** {kinds}")
            viable = tc.evidence.get("viable_contexts", [])
            if viable is not None:
                lines.append(f"**Viable injection contexts after filtering:** {', '.join(viable) or 'none'}")
            lines.append("")

        # CSP analysis
        if tc.evidence.get("csp_present"):
            csp_issues = tc.evidence.get("csp_issues", [])
            csp_strengths = tc.evidence.get("csp_strengths", [])
            csp_note = tc.evidence.get("csp_note", "")
            lines += ["### Content Security Policy", ""]
            if csp_note:
                lines.append(csp_note)
                lines.append("")
            if csp_issues:
                lines += ["**Weaknesses:**", ""]
                for issue in csp_issues:
                    lines.append(f"- ⚠ {issue}")
                lines.append("")
            if csp_strengths:
                lines += ["**Strengths:**", ""]
                for s in csp_strengths:
                    lines.append(f"- ✓ {s}")
                lines.append("")
        elif tc.evidence.get("csp_present") is False:
            lines += [
                "### Content Security Policy",
                "",
                "⚠ No CSP header detected — no browser-level XSS mitigation in place.",
                "",
            ]

        # WAF
        waf = tc.evidence.get("waf_detected")
        if waf:
            lines += [
                "### WAF / Security Control",
                "",
                f"⚠ **{waf}** was detected during testing. "
                "Some payloads may have been blocked — the delivered payload(s) above "
                "survived the filter.",
                "",
            ]

        # DOM XSS signals
        dom_flows = tc.evidence.get("dom_flows", [])
        dom_sources = tc.evidence.get("dom_sources", [])
        dom_sinks = tc.evidence.get("dom_sinks", [])
        if dom_flows or dom_sources or dom_sinks:
            lines += ["### DOM XSS Signals (Static Analysis)", ""]
            if dom_sources:
                lines.append(f"**Sources detected:** {', '.join(s['name'] for s in dom_sources)}")
            if dom_sinks:
                lines.append(f"**Sinks detected:** {', '.join(s['name'] for s in dom_sinks)}")
            if dom_flows:
                lines.append("\n**Potential source→sink flows:**\n")
                for flow in dom_flows[:5]:
                    lines.append(
                        f"- {flow['source']} → {flow['sink']} "
                        f"(confidence: {flow['confidence']}, risk: {flow['risk']})"
                    )
            lines.append("")

        # Technologies
        tech_summary = tc.evidence.get("tech_summary", "")
        if tech_summary and tech_summary != "No framework fingerprints detected":
            lines += ["### Technology Stack", "", tech_summary, ""]
            if tc.evidence.get("framework_auto_escapes"):
                lines.append(
                    "⚠ Detected framework uses HTML auto-escaping by default — "
                    "this finding bypassed it via a different injection vector."
                )
                lines.append("")

        # Reproducibility
        if tc.evidence.get("reproducible") is True:
            lines += ["### Reproducibility", "", "✓ Confirmed reproducible on repeat requests.", ""]
        elif tc.evidence.get("reproducible") is False:
            lines += ["### Reproducibility", "",
                      "⚠ Could not reproduce on first retry — endpoint may be unstable or rate-limited.", ""]

        # Screenshot
        if tc.screenshot_path:
            lines += [
                "### Browser Evidence",
                "",
                f"Screenshot saved to: `{tc.screenshot_path}`",
                "",
            ]

        lines += ["---", ""]

    return "\n".join(lines)
