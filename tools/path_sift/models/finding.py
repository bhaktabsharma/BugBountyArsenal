"""models/finding.py – Full structured finding with evidence."""
from sqlalchemy import Column, String, Float, Integer, JSON, ForeignKey, DateTime
from sqlalchemy.orm import relationship
from models.base import Base
import datetime


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String, primary_key=True)
    scan_id = Column(String)
    candidate_id = Column(String, ForeignKey("candidates.id"))

    # Core classification
    vulnerability_type = Column(String)           # path_traversal | lfi | arbitrary_file_read
    detection_method = Column(String)             # signature | behavioral | error
    status = Column(String)                       # FindingStatus enum value
    severity = Column(String)                     # FindingSeverity enum value
    confidence = Column(Float, default=0.0)       # 0.0 – 1.0

    # Target context
    target_url = Column(String)
    endpoint = Column(String)
    http_method = Column(String)
    param_name = Column(String)
    param_location = Column(String)
    original_value = Column(String)

    # Test specifics
    test_payload = Column(String)
    transformation_chain = Column(JSON, default=list)
    injected_value = Column(String)

    # Evidence (full structured dict)
    evidence = Column(JSON, default=dict)

    # Reproducibility
    confirmation_attempts = Column(Integer, default=0)
    successful_confirmations = Column(Integer, default=0)
    reproducibility_ratio = Column(Float, default=0.0)

    # WAF / Platform
    waf_detected = Column(String, default="none")
    platform_inference = Column(String, default="unknown")

    # Meta
    manual_verification_status = Column(String, default="pending")
    notes = Column(String, default="")
    created_at = Column(DateTime, default=datetime.datetime.utcnow)

    candidate = relationship("Candidate", back_populates="findings")

    def __repr__(self) -> str:
        return f"<Finding {self.vulnerability_type} [{self.status}] conf={self.confidence:.2f}>"
