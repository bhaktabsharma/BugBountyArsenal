import csv
from pathlib import Path
from datetime import datetime, timezone
from typing import List
from sqlreconx.core.models import Finding


class CSVReporter:
    FIELDS = [
        "id", "target", "parameter", "injection_point", "injection_type",
        "db_type", "confidence", "severity", "status", "payload",
        "remediation", "waf_detected", "timestamp",
    ]

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def write(self, findings: List[Finding], target: str, session_id: str, scan_duration: float = 0.0) -> Path:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        out = self.output_dir / f"sqlreconx_{ts}.csv"
        with open(out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=self.FIELDS, extrasaction="ignore")
            writer.writeheader()
            for finding in findings:
                writer.writerow({
                    "id": finding.id,
                    "target": finding.target,
                    "parameter": finding.parameter,
                    "injection_point": finding.injection_point,
                    "injection_type": finding.injection_type,
                    "db_type": finding.db_type,
                    "confidence": finding.confidence,
                    "severity": finding.severity,
                    "status": finding.status,
                    "payload": finding.payload,
                    "remediation": finding.remediation,
                    "waf_detected": finding.waf_detected or "",
                    "timestamp": finding.timestamp,
                })
        return out
