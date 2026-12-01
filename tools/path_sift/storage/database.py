"""
storage/database.py – Async SQLite database initialization and session factory.
All state persists to pathsift.db for crash recovery and resume support.
"""
from contextlib import asynccontextmanager
from sqlalchemy.ext.asyncio import (
    create_async_engine,
    AsyncSession,
    async_sessionmaker,
)
from models import Base

DB_URL = "sqlite+aiosqlite:///pathsift.db"

_engine = None
_session_factory = None


async def init_db(db_url: str = DB_URL) -> None:
    """Initialize the database, creating tables if they don't exist."""
    global _engine, _session_factory
    _engine = create_async_engine(db_url, echo=False, future=True)
    _session_factory = async_sessionmaker(
        _engine, class_=AsyncSession, expire_on_commit=False
    )
    async with _engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


@asynccontextmanager
async def get_session():
    """Async context manager providing a database session."""
    if _session_factory is None:
        raise RuntimeError("Database not initialized. Call init_db() first.")
    async with _session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def get_engine():
    return _engine
