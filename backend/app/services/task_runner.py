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
        from app.agents.orchestrator import EventRecorder
        from app.db.models import AnalysisStatus
        from app.db.orm import AnalysisModel
        from sqlalchemy import select

        logger.info(f"TaskRunner starting triage worker for analysis '{analysis_id}'")
        async with self.session_maker() as session:
            try:
                pipeline = TriagePipeline(db=session)
                await pipeline.execute(analysis_id)
            except Exception as exc:
                logger.exception(
                    f"Unhandled exception in background triage worker for '{analysis_id}': {exc}"
                )
                try:
                    await session.rollback()
                    stmt = select(AnalysisModel).where(AnalysisModel.id == analysis_id)
                    res = await session.execute(stmt)
                    analysis = res.scalars().first()
                    if analysis and analysis.status not in (AnalysisStatus.COMPLETED.value, AnalysisStatus.FAILED.value):
                        analysis.status = AnalysisStatus.FAILED.value
                        await session.commit()

                        recorder = EventRecorder(analysis_id=analysis_id, db=session)
                        await recorder.init_seq()
                        await recorder.emit(
                            "error",
                            "Triage",
                            f"Triage pipeline failed: {exc}",
                            {"status": AnalysisStatus.FAILED.value, "error": str(exc)},
                        )
                except Exception as rollback_err:
                    logger.exception(
                        f"Failed to record FAILED status for triage '{analysis_id}': {rollback_err}"
                    )
                    try:
                        await session.rollback()
                    except Exception:
                        pass

    async def run_agents_task(self, analysis_id: UUID) -> None:
        """
        Background worker entrypoint to execute the multi-agent orchestration loop.
        Allocates a dedicated DB session to avoid lifecycle collision with request scope.
        """
        from app.agents.orchestrator import run_orchestrator
        from app.agents.orchestrator import EventRecorder
        from app.db.models import AnalysisStatus
        from app.db.orm import AnalysisModel
        from sqlalchemy import select

        logger.info(f"TaskRunner starting agent orchestration for analysis '{analysis_id}'")
        async with self.session_maker() as session:
            try:
                await run_orchestrator(analysis_id, session)
            except Exception as exc:
                logger.exception(
                    f"Unhandled exception in background agent worker for '{analysis_id}': {exc}"
                )
                try:
                    await session.rollback()
                    stmt = select(AnalysisModel).where(AnalysisModel.id == analysis_id)
                    res = await session.execute(stmt)
                    analysis = res.scalars().first()
                    if analysis and analysis.status not in (AnalysisStatus.COMPLETED.value, AnalysisStatus.FAILED.value):
                        analysis.status = AnalysisStatus.FAILED.value
                        await session.commit()

                        recorder = EventRecorder(analysis_id=analysis_id, db=session)
                        await recorder.init_seq()
                        await recorder.emit(
                            "error",
                            "TaskRunner",
                            f"Analysis terminated due to unhandled error: {exc}",
                            {"status": AnalysisStatus.FAILED.value, "error": str(exc)},
                        )
                except Exception as rollback_err:
                    logger.exception(
                        f"Failed to record FAILED status for analysis '{analysis_id}': {rollback_err}"
                    )
                    try:
                        await session.rollback()
                    except Exception:
                        pass



task_runner = TaskRunner()
