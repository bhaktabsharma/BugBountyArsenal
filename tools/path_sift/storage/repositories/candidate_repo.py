"""storage/repositories/candidate_repo.py – CRUD for Candidate records."""
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from models.candidate import Candidate


class CandidateRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def create(self, candidate: Candidate) -> Candidate:
        self.session.add(candidate)
        await self.session.flush()
        return candidate

    async def get(self, candidate_id: str) -> Candidate | None:
        result = await self.session.execute(
            select(Candidate).where(Candidate.id == candidate_id)
        )
        return result.scalar_one_or_none()

    async def list_for_scan(self, scan_id: str) -> list[Candidate]:
        result = await self.session.execute(
            select(Candidate).where(Candidate.scan_id == scan_id)
        )
        return list(result.scalars().all())

    async def list_incomplete(self, scan_id: str) -> list[Candidate]:
        """Return candidates that haven't been fully processed (for resume)."""
        terminal = {"confirmed", "false_positive", "skipped", "error", "completed"}
        result = await self.session.execute(
            select(Candidate).where(Candidate.scan_id == scan_id)
        )
        all_c = list(result.scalars().all())
        return [c for c in all_c if c.state not in terminal]

    async def update_state(self, candidate: Candidate, state: str) -> None:
        candidate.state = state
        await self.session.flush()

    async def save(self, candidate: Candidate) -> None:
        await self.session.merge(candidate)
        await self.session.flush()
