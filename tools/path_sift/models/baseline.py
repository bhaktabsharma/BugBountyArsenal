"""models/baseline.py – Baseline response collection per candidate."""
from sqlalchemy import Column, String, Float, Integer, JSON, ForeignKey
from sqlalchemy.orm import relationship
from models.base import Base


class Baseline(Base):
    __tablename__ = "baselines"

    id = Column(String, primary_key=True)
    candidate_id = Column(String, ForeignKey("candidates.id"))

    # Aggregated from N baseline samples
    status_codes = Column(JSON, default=list)       # list of ints
    avg_length = Column(Float, default=0.0)
    length_variance = Column(Float, default=0.0)
    content_types = Column(JSON, default=list)       # list of strings
    avg_response_time = Column(Float, default=0.0)
    stability_score = Column(Float, default=1.0)    # 0=unstable, 1=stable
    body_sample = Column(String, default="")        # truncated sample of first response
    error_signatures = Column(JSON, default=list)   # error strings found in baseline
    redirect_urls = Column(JSON, default=list)

    candidate = relationship("Candidate", back_populates="baselines")
