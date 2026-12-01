"""models/candidate.py – Candidate parameter under test."""
from sqlalchemy import Column, String, Integer, Float, ForeignKey, JSON, DateTime
from sqlalchemy.orm import relationship
from models.base import Base
from core.state_machine import CandidateState
import datetime


class Candidate(Base):
    __tablename__ = "candidates"

    id = Column(String, primary_key=True)
    scan_id = Column(String, ForeignKey("scans.id"))

    # State machine
    state = Column(String, default=CandidateState.CREATED.value)

    # Target info
    url = Column(String)
    method = Column(String, default="GET")
    param_name = Column(String)
    param_location = Column(String)   # query | post | json | path | header | cookie
    original_value = Column(String, default="")

    # Full request context (store all other params so we inject ONLY this one)
    all_query_params = Column(JSON, default=dict)    # {name: value}
    all_post_params  = Column(JSON, default=dict)
    all_json_body    = Column(JSON, default=None)
    extra_headers    = Column(JSON, default=dict)
    cookies          = Column(JSON, default=dict)
    content_type     = Column(String, default="")

    # Scoring
    score = Column(Float, default=0.0)
    priority = Column(Integer, default=0)
    score_factors = Column(JSON, default=list)   # list of reason strings

    # Detection
    confidence = Column(Float, default=0.0)
    waf_detected = Column(String, default="none")
    platform_inference = Column(String, default="unknown")
    platform_confidence = Column(Float, default=0.0)

    # Stats
    requests_made = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow)

    scan = relationship("Scan", back_populates="candidates")
    baselines = relationship("Baseline", back_populates="candidate", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="candidate", cascade="all, delete-orphan")

    def __repr__(self) -> str:
        return f"<Candidate {self.param_location}:{self.param_name} @ {self.url}>"
