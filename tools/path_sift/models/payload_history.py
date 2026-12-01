"""
models/payload_history.py – Per-payload test result storage.

Every payload tested against every candidate is recorded here.
Reports can then show exactly what was tested, what responded,
and which payloads triggered observations vs. nothing.

This table is optional — enabled via --save-payload-history flag.
"""
from sqlalchemy import Column, String, Integer, Float, ForeignKey, DateTime, JSON
from sqlalchemy.orm import relationship
from models.base import Base
import datetime


class PayloadResult(Base):
    __tablename__ = "payload_results"

    id            = Column(String, primary_key=True)
    candidate_id  = Column(String, ForeignKey("candidates.id"), index=True)
    scan_id       = Column(String, index=True)

    # What was tested
    payload       = Column(String)
    injected_value= Column(String)
    transformation= Column(String, default="plain")
    stage         = Column(Integer, default=0)

    # Response
    response_status = Column(Integer, default=0)
    response_length = Column(Integer, default=0)
    response_time_ms= Column(Float, default=0.0)
    response_snippet= Column(String, default="")    # first 300 chars

    # Detection outcome
    signal_type   = Column(String, default="none")   # signature|behavioral|mime|entropy|error|none
    category      = Column(String, default="")        # e.g. linux_passwd
    confidence    = Column(Float, default=0.0)
    result        = Column(String, default="no_evidence")  # no_evidence|potential|high_confidence|confirmed
    detector      = Column(String, default="")

    # Similarity to baseline
    similarity    = Column(Float, default=1.0)        # 1.0 = identical to baseline

    created_at    = Column(DateTime, default=datetime.datetime.utcnow)
