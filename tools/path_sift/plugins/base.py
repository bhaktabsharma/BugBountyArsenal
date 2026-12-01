"""
plugins/base.py – Plugin base classes for PathSift extensions.

Plugins integrate without modifying core code.
Drop a Python file in the plugins/ directory and it loads automatically.

Available plugin types:
  PayloadPlugin    – Add custom payload families
  DetectorPlugin   – Add custom detection logic
  EncoderPlugin    – Add custom encoding transforms
  ReporterPlugin   – Add custom report formats
  FingerprintPlugin – Add custom response fingerprinting
"""
from abc import ABC, abstractmethod
from typing import Optional
from dataclasses import dataclass


# ── Payload Plugin ────────────────────────────────────────────────────────────

class PayloadPlugin(ABC):
    """
    Add custom payloads for specific scenarios.
    Example use: vendor-specific paths, custom applications, proprietary frameworks.
    """
    name: str = "unnamed_payload_plugin"
    description: str = ""
    version: str = "1.0"

    @abstractmethod
    def get_payloads(
        self,
        platform: str = "unknown",
        framework: str = "unknown",
        context: Optional[dict] = None,
    ) -> list[str]:
        """Return list of payload strings for this plugin."""
        ...

    def get_priority(self) -> int:
        """Return execution priority (lower = runs first). Default: 100."""
        return 100


# ── Detector Plugin ───────────────────────────────────────────────────────────

@dataclass
class DetectorFinding:
    """Result from a detector plugin."""
    status: str          # "confirmed" | "high_confidence" | "potential" | "no_finding"
    confidence: float
    vuln_type: str
    evidence: dict
    payload: str
    matched: str         # what matched (pattern, condition, etc.)


class DetectorPlugin(ABC):
    """
    Add custom detection logic beyond file signatures.
    Example use: app-specific error messages, custom file content.
    """
    name: str = "unnamed_detector_plugin"
    description: str = ""

    @abstractmethod
    async def detect(
        self,
        response_body: str,
        response_status: int,
        response_headers: dict,
        payload: str,
        candidate_context: dict,
    ) -> Optional[DetectorFinding]:
        """
        Analyze a response for vulnerability indicators.
        Return DetectorFinding or None if nothing found.
        """
        ...


# ── Encoder Plugin ────────────────────────────────────────────────────────────

class EncoderPlugin(ABC):
    """
    Add custom payload encoding/transformation.
    Example use: application-specific encoding, custom obfuscation.
    """
    name: str = "unnamed_encoder_plugin"
    description: str = ""

    @abstractmethod
    def encode(self, payload: str) -> Optional[str]:
        """
        Transform a payload string. Return None to skip this encoder.
        """
        ...

    def get_transform_name(self) -> str:
        return self.name


# ── Reporter Plugin ───────────────────────────────────────────────────────────

class ReporterPlugin(ABC):
    """
    Add custom report output formats.
    Example use: JIRA ticket creation, Slack alerts, custom PDF format.
    """
    name: str = "unnamed_reporter_plugin"
    format_name: str = "custom"
    description: str = ""

    @abstractmethod
    def generate(self, scan, findings, candidates) -> str:
        """Generate report content. Return as string."""
        ...

    def get_file_extension(self) -> str:
        return ".txt"


# ── Fingerprint Plugin ────────────────────────────────────────────────────────

class FingerprintPlugin(ABC):
    """
    Add custom response fingerprinting dimensions.
    Example use: application-specific content normalization.
    """
    name: str = "unnamed_fingerprint_plugin"
    description: str = ""

    @abstractmethod
    def fingerprint(self, response_body: str, response_headers: dict) -> dict:
        """
        Return a dict of fingerprint dimensions.
        These will be merged into the main fingerprint.
        """
        ...
