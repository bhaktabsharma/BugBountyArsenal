import csv
import io
from typing import List

from ..core.models import TestCase
from ..core.engine import ScanEngine


def generate(test_cases: List[TestCase], scan_id: str) -> str:
    findings = ScanEngine.to_findings(test_cases, scan_id)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "scan_id", "url", "parameter", "location", "state", "confidence",
        "confirmed", "context", "payload", "payloads_tried_count", "screenshot_path",
    ])
    for f in findings:
        writer.writerow([
            f.scan_id, f.url, f.parameter, f.location, f.state, f.confidence,
            f.confirmed, f.context or "", f.payload or "", len(f.payloads_tried),
            f.screenshot_path or "",
        ])
    return buf.getvalue()
