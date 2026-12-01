"""models/scan.py – Persistent scan record."""
from sqlalchemy import Column, String, JSON, DateTime
from sqlalchemy.orm import relationship
from models.base import Base
import datetime


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True)
    state = Column(String, default="created")
    config = Column(JSON)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    # stats
    total_candidates = Column(String, default="0")
    tested_candidates = Column(String, default="0")
    total_requests = Column(String, default="0")

    candidates = relationship("Candidate", back_populates="scan", lazy="dynamic")

    def __repr__(self) -> str:
        return f"<Scan id={self.id} state={self.state}>"
