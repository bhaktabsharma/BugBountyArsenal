"""
SQLReconX v4.1 — Manual Review Exporter

Generates a self-contained, reproducible testing package for ambiguous findings
that need human verification. Satisfies PHASE 27 requirements.

Output: JSON + Markdown + curl reproduction commands
"""
from __future__ import annotations
import json
from pathlib import Path
from datetime import datetime, timezone
from typing import List
from sqlreconx.core.models import Finding, FindingStatus


def _build_curl(finding: Finding) -> str:
    """Generate a curl command to reproduce the finding."""
    url = finding.target
    payload = finding.payload or "PAYLOAD_HERE"
    param = finding.parameter
    location = finding.injection_point
    method = "GET"

    if location == "query":
        from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        qs[param] = [payload]
        new_url = urlunparse(parsed._replace(
            query="&".join(f"{k}={v[0]}" for k, v in qs.items())
        ))
        return f"curl -v '{new_url}'"

    elif location == "post":
        return (f"curl -v -X POST '{url}' "
                f"-d '{param}={payload}'")

    elif location == "json":
        return (f"curl -v -X POST '{url}' "
                f"-H 'Content-Type: application/json' "
                f"-d '{{\"{param}\": \"{payload}\"}}'")

    elif location == "header":
        return (f"curl -v '{url}' "
                f"-H '{param}: {payload}'")

    return f"curl -v '{url}'  # Manual reproduction required for {location}"


def generate_manual_review_package(
    finding: Finding,
    output_dir: str = "./reports/manual_review",
) -> Path:
    """
    Generate a complete manual review package for a single ambiguous finding.
    Returns path to the generated directory.
    """
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out = Path(output_dir) / f"manual_review_{finding.parameter}_{ts}"
    out.mkdir(parents=True, exist_ok=True)

    status_val = (finding.status.value
                  if hasattr(finding.status, "value") else str(finding.status))

    # ── JSON package ──────────────────────────────────────────────────
    package = {
        "manual_review_package": {
            "generated": datetime.now(timezone.utc).isoformat(),
            "finding_id": finding.id,
        },
        "target": {
            "url": finding.target,
            "endpoint": finding.endpoint,
            "parameter": finding.parameter,
            "injection_point": finding.injection_point,
            "http_method": "GET",  # Would need to store this on Finding
        },
        "detection": {
            "injection_type": finding.injection_type,
            "db_type": finding.db_type,
            "payload_used": finding.payload,
            "confidence": finding.confidence,
            "severity": finding.severity,
            "status": status_val,
            "reproducibility": finding.reproducibility,
        },
        "evidence": finding.evidence,
        "contributing_factors": finding.contributing_factors,
        "degrading_factors": finding.degrading_factors,
        "waf_detected": finding.waf_detected,
        "why_manual_review": _explain_manual_review(finding),
        "recommended_next_steps": _recommended_steps(finding),
        "reproduction": {
            "curl_command": _build_curl(finding),
            "payload": finding.payload,
            "expected_signal": _expected_signal(finding),
        },
        "remediation": finding.remediation,
    }

    json_path = out / "finding.json"
    json_path.write_text(json.dumps(package, indent=2, default=str))

    # ── Markdown report ───────────────────────────────────────────────
    md = _build_markdown(finding, package)
    (out / "manual_review.md").write_text(md)

    # ── Shell reproduction script ─────────────────────────────────────
    shell = _build_shell_script(finding)
    sh_path = out / "reproduce.sh"
    sh_path.write_text(shell)

    return out


def _explain_manual_review(f: Finding) -> str:
    reasons = []
    if f.reproducibility < 0.67:
        reasons.append(f"Low reproducibility ({f.reproducibility:.0%}) — signal inconsistent")
    if f.confidence < 0.72:
        reasons.append(f"Below HIGH_CONFIDENCE threshold ({f.confidence:.0%})")
    if f.waf_detected:
        reasons.append(f"WAF detected ({f.waf_detected}) — may interfere with signals")
    if not f.contributing_factors:
        reasons.append("Insufficient corroborating evidence")
    return "; ".join(reasons) if reasons else "Ambiguous signal requiring human judgment"


def _recommended_steps(f: Finding) -> List[str]:
    steps = [
        "1. Verify the target is in scope for testing",
        f"2. Run the curl reproduction command against {f.endpoint}",
        "3. Observe whether the expected signal appears in the response",
        "4. Try 3+ repetitions to check reproducibility",
    ]
    if f.injection_type == "boolean":
        steps.append("5. Compare true/false payload responses manually")
    elif f.injection_type == "time_based":
        steps.append("5. Measure response time with and without the SLEEP payload")
    elif f.injection_type == "error_based":
        steps.append("5. Look for database error text in the response")
    if f.waf_detected:
        steps.append(f"6. WAF ({f.waf_detected}) detected — try URL encoding or inline comments")
    return steps


def _expected_signal(f: Finding) -> str:
    signals = {
        "error_based":      "SQL error message in response body",
        "boolean":          "Meaningful response difference between true/false payloads",
        "time_based":       "Significant response delay (>3s above baseline)",
        "union":            "Additional data reflected in response",
        "stacked":          "Status change or length change after second query",
        "header_injection": "Behavior change when header is injected",
        "json_injection":   "SQL error or behavior change in JSON response",
    }
    return signals.get(f.injection_type, "Anomalous response compared to baseline")


def _build_markdown(f: Finding, pkg: dict) -> str:
    status_val = pkg["detection"]["status"]
    curl = pkg["reproduction"]["curl_command"]
    return f"""# Manual Review Required — {f.parameter}

**Status:** {status_val}  
**Confidence:** {f.confidence:.0%}  
**Reproducibility:** {f.reproducibility:.0%}  
**Severity:** {f.severity.upper()}  

## Why Manual Review?
{pkg['why_manual_review']}

## Target
- **URL:** `{f.target}`
- **Endpoint:** `{f.endpoint}`
- **Parameter:** `{f.parameter}`
- **Injection Point:** `{f.injection_point}`
- **Injection Type:** `{f.injection_type}`
- **DB Type:** `{f.db_type}`
- **WAF:** {f.waf_detected or 'None detected'}

## Reproduction

```bash
{curl}
```

**Payload:** `{f.payload or 'N/A'}`  
**Expected signal:** {pkg['reproduction']['expected_signal']}

## Evidence

| Factor | Value |
|--------|-------|
""" + "".join(
        f"| {k} | `{v}` |\n"
        for k, v in f.evidence.items()
        if not k.startswith("response_")
    ) + f"""

## Contributing Factors
{''.join(f'- ✅ {x}' + chr(10) for x in f.contributing_factors) or 'None'}

## Degrading Factors
{''.join(f'- ⚠️ {x}' + chr(10) for x in f.degrading_factors) or 'None'}

## Recommended Steps
{''.join(f'{s}' + chr(10) for s in pkg['recommended_next_steps'])}

## Remediation
{f.remediation}

---
*Generated by SQLReconX v4.1 — For authorized penetration testing only*
"""


def _build_shell_script(f: Finding) -> str:
    curl = _build_curl(f)
    return f"""#!/bin/bash
# SQLReconX Manual Review Reproduction Script
# Finding: {f.parameter} ({f.injection_type})
# Generated: {datetime.now(timezone.utc).isoformat()}
# WARNING: Only run against authorized targets

echo "=== Baseline Request ==="
curl -v '{f.target}'

echo ""
echo "=== Detection Payload ==="
{curl}

echo ""
echo "Expected: {_expected_signal(f)}"
echo "Run this 3+ times and compare responses"
"""
