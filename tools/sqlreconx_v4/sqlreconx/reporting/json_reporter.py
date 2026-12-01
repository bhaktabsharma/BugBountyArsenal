import json
from pathlib import Path
from datetime import datetime, timezone
from typing import List
from sqlreconx.core.models import Finding

REDACT_KEYS = {"authorization", "cookie", "token", "password", "secret", "api_key", "x-api-key"}


def _redact(evidence: dict) -> dict:
    return {
        k: "***REDACTED***" if any(r in k.lower() for r in REDACT_KEYS) else v
        for k, v in evidence.items()
    }


class JSONReporter:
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
        status_counts = {}
        for f in findings:
            sv = f.status.value if hasattr(f.status, 'value') else str(f.status)
            status_counts[sv] = status_counts.get(sv, 0) + 1

        payload = {
            "meta": {
                "tool": "SQLReconX", "version": "4.0.0",
                "scan_id": scan_id, "target": target,
                "profile": profile,
                "generated": datetime.now(timezone.utc).isoformat(),
                "scan_duration_s": round(scan_duration, 2),
                "total_requests": total_requests,
                "total_candidates": total_candidates,
                "total_findings": len(findings),
            },
            "summary": {
                "critical": sum(1 for f in findings if f.severity == "critical"),
                "high":     sum(1 for f in findings if f.severity == "high"),
                "medium":   sum(1 for f in findings if f.severity == "medium"),
                "low":      sum(1 for f in findings if f.severity == "low"),
                "by_status": status_counts,
            },
            "findings": [self._serialize(f) for f in findings],
        }
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        out = self.output_dir / f"sqlreconx_{ts}.json"
        out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        return out

    def _serialize(self, f: Finding) -> dict:
        from dataclasses import asdict
        return {
            "id": f.id,
            "target": f.target,
            "endpoint": f.endpoint,
            "parameter": f.parameter,
            "injection_point": f.injection_point,
            "injection_type": f.injection_type,
            "db_type": f.db_type,
            "confidence": f.confidence,
            "severity": f.severity,
            "status": f.status.value if hasattr(f.status, 'value') else str(f.status),
            "reproducibility": f.reproducibility,
            "payload": f.payload,
            "evidence": _redact(f.evidence),
            "contributing_factors": f.contributing_factors,
            "degrading_factors": f.degrading_factors,
            "remediation": f.remediation,
            "waf_detected": f.waf_detected,
            "timestamp": f.timestamp,
            "extraction": (
                asdict(f.extraction) if f.extraction else None
            ),
        }
