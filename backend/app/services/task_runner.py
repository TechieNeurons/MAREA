"""
Asynchronous Background Task Runner for MAREA Triage and Analysis Lifecycles.
"""

from __future__ import annotations

import logging
from uuid import UUID

from app.db.database import AsyncSessionLocal
from app.triage.pipeline import TriagePipeline

logger = logging.getLogger("marea.task_runner")


class TaskRunner:
    """Orchestrates asynchronous background tasks outside the HTTP request lifecycle."""

    def __init__(self, session_maker=None):
        self._session_maker = session_maker

    @property
    def session_maker(self):
        return self._session_maker or AsyncSessionLocal

    @session_maker.setter
    def session_maker(self, value):
        self._session_maker = value

    async def run_triage_task(self, analysis_id: UUID) -> None:
        """
        Background worker entrypoint to execute deterministic static analysis.
        Allocates a dedicated DB session to avoid lifecycle collision with request scope.
        """
        logger.info(f"TaskRunner starting triage worker for analysis '{analysis_id}'")
        async with self.session_maker() as session:
            try:
                pipeline = TriagePipeline(db=session)
                await pipeline.execute(analysis_id)
            except Exception as exc:
                logger.error(
                    f"Unhandled exception in background triage worker for '{analysis_id}': {exc}",
                    exc_info=True
                )

    async def run_agents_task(self, analysis_id: UUID) -> None:
        """
        Background worker entrypoint to execute the multi-agent orchestration loop.
        Allocates a dedicated DB session to avoid lifecycle collision with request scope.
        """
        from app.agents.orchestrator import run_orchestrator

        logger.info(f"TaskRunner starting agent orchestration for analysis '{analysis_id}'")
        async with self.session_maker() as session:
            try:
                await run_orchestrator(analysis_id, session)
            except Exception as exc:
                logger.error(
                    f"Unhandled exception in background agent worker for '{analysis_id}': {exc}",
                    exc_info=True
                )



task_runner = TaskRunner()
