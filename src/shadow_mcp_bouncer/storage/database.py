"""Async SQLAlchemy engine, session management, and database healthchecks."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from shadow_mcp_bouncer.storage.db_models import Base


class Database:
    """Async database lifecycle wrapper."""

    def __init__(self, database_url: str, *, echo: bool = False) -> None:
        self._url = database_url
        kwargs: dict[str, Any] = {"echo": echo, "future": True}
        if not database_url.startswith("sqlite"):
            kwargs["pool_pre_ping"] = True
            kwargs["pool_size"] = 10
            kwargs["max_overflow"] = 20
        self._engine: AsyncEngine = create_async_engine(database_url, **kwargs)
        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self._engine,
            expire_on_commit=False,
            class_=AsyncSession,
        )

    @property
    def engine(self) -> AsyncEngine:
        return self._engine

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Yield an async session with rollback-on-error semantics."""
        async with self._session_factory() as sess:
            try:
                yield sess
            except Exception:
                await sess.rollback()
                raise

    async def create_tables(self) -> None:
        """Create schema tables idempotently (used for tests or dev bootstrap)."""
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def ping(self) -> bool:
        """Return True if a lightweight query succeeds."""
        try:
            async with self._engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return True
        except Exception:
            return False

    async def dispose(self) -> None:
        """Close pooled database connections."""
        await self._engine.dispose()
