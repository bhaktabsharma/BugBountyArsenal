"""storage/repositories/scan_repo.py – CRUD for Scan records."""
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from models.scan import Scan


class ScanRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def create(self, scan: Scan) -> Scan:
        self.session.add(scan)
        await self.session.flush()
        return scan

    async def get(self, scan_id: str) -> Scan | None:
        result = await self.session.execute(
            select(Scan).where(Scan.id == scan_id)
        )
        return result.scalar_one_or_none()

    async def update_state(self, scan: Scan, state: str) -> None:
        scan.state = state
        await self.session.flush()

    async def increment_requests(self, scan_id: str, count: int = 1) -> None:
        result = await self.session.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one_or_none()
        if scan:
            current = int(scan.total_requests or 0)
            scan.total_requests = str(current + count)
            await self.session.flush()
