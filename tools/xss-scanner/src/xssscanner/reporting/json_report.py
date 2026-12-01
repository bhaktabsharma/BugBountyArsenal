from datetime import datetime
from typing import List

from ..core.models import TestCase
from ..core.engine import ScanEngine


def generate(test_cases: List[TestCase], scan_id: str, started_at: datetime,
             finished_at: datetime | None = None) -> dict:
    findings = ScanEngine.to_findings(test_cases, scan_id)
    return {
        "scan_id": scan_id,
        "started_at": started_at.isoformat() if started_at else None,
        "finished_at": finished_at.isoformat() if finished_at else None,
        "targets_tested": len({tc.target.url for tc in test_cases}),
        "parameters_tested": len(test_cases),
        "findings": [f.model_dump() for f in findings],
    }
