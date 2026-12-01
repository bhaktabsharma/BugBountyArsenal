"""storage/repositories/finding_repo.py – CRUD for Finding records."""
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from models.finding import Finding
from models.candidate import Candidate


class FindingRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def create(self, finding: Finding) -> Finding:
        self.session.add(finding)
        await self.session.flush()
        return finding

    async def list_for_scan(self, scan_id: str) -> list[Finding]:
        result = await self.session.execute(
            select(Finding)
            .join(Candidate, Finding.candidate_id == Candidate.id)
            .where(Candidate.scan_id == scan_id)
        )
        return list(result.scalars().all())

    async def exists(
        self, scan_id: str, endpoint: str, method: str,
        param_name: str, param_location: str, vuln_type: str
    ) -> bool:
        """Check if a logically identical finding already exists (dedup)."""
        result = await self.session.execute(
            select(Finding)
            .join(Candidate, Finding.candidate_id == Candidate.id)
            .where(
                Candidate.scan_id == scan_id,
                Finding.endpoint == endpoint,
                Finding.http_method == method,
                Finding.param_name == param_name,
                Finding.param_location == param_location,
                Finding.vulnerability_type == vuln_type,
            )
        )
        return result.scalar_one_or_none() is not None
