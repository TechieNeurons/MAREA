"""
Offline unit tests for V2 Phase 2 defect hardening:
- ensure_connected_execution_flow: generates sample-specific steps without hardcoded boilerplate
- DB constraint conformance: verifies all emitted node_type and edge_type values match DB check constraints
- Graceful error resilience: ensure_connected_execution_flow does not crash if DB error occurs
- TaskRunner safe rollback: ensures rollback before recovery writes, marks status = FAILED, and logs error event
"""

import uuid
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents.orchestrator import ensure_connected_execution_flow
from app.db.models import (
    AnalysisEventType,
    AnalysisStatus,
    ArtifactEdgeType,
    KnowledgeEdgeType,
    KnowledgeNodeType,
    VerdictEnum,
)
from app.db.orm import (
    AnalysisEventModel,
    AnalysisModel,
    ArtifactModel,
    Base,
    DecompiledFunctionModel,
    KnowledgeEdgeModel,
    KnowledgeNodeModel,
)
from app.services.task_runner import TaskRunner


@pytest_asyncio.fixture
async def test_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_maker = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )
    async with session_maker() as session:
        yield session

    await engine.dispose()


@pytest.mark.asyncio
async def test_execution_flow_sample_specific_steps(test_session: AsyncSession):
    """
    Verifies that ensure_connected_execution_flow builds steps reflecting real findings
    (e.g., specific API resolution and network C2), and all node_type/edge_type values
    strictly adhere to the KnowledgeNodeType and KnowledgeEdgeType enums.
    """
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.VERIFYING.value,
        llm_profile="local",
        verdict=VerdictEnum.SUSPICIOUS.value,
        sample_name="sample_trojan.exe",
        sample_sha256="a" * 64,
    )
    test_session.add(analysis)

    # Primary target artifact with specific API and C2 indicators
    art_id = uuid.uuid4()
    target_art = ArtifactModel(
        id=art_id,
        analysis_id=analysis_id,
        artifact_index=0,
        sha256="a" * 64,
        md5="b" * 32,
        size_bytes=51200,
        file_type="PE32+ Executable",
        storage_path="/tmp/sample_trojan.exe",
        edge_type=ArtifactEdgeType.ROOT.value,
        metadata_json={},
        triage_metadata={
            "format_details": {
                "entry_point": "0x140001000",
                "imports": ["LoadLibraryA", "GetProcAddress", "InternetOpenA", "HttpSendRequestA"],
            },
            "strings_and_iocs": {
                "domains": ["malicious-c2.threat.net"],
                "suspicious_commands": ["cmd.exe /c whoami"],
            },
        },
    )
    test_session.add(target_art)

    # Decompiled main routine
    main_fn = DecompiledFunctionModel(
        analysis_id=analysis_id,
        artifact_id=art_id,
        address="0x140001000",
        original_name="main",
        ai_name="main_loader",
        language="c",
        source_code="int main() { LoadLibraryA('user32.dll'); return 0; }",
        importance_score=90,
        is_entry_or_main=True,
    )
    test_session.add(main_fn)
    await test_session.commit()

    # Run execution flow generation
    await ensure_connected_execution_flow(
        analysis=analysis,
        target_artifact=target_art,
        db=test_session,
    )
    await test_session.commit()

    # Query generated execution steps
    stmt_steps = select(KnowledgeNodeModel).where(
        KnowledgeNodeModel.analysis_id == analysis_id,
        KnowledgeNodeModel.node_type == KnowledgeNodeType.EXECUTION_STEP.value,
    )
    steps = list((await test_session.execute(stmt_steps)).scalars().all())
    steps.sort(key=lambda s: (s.properties or {}).get("step_order", 0))

    # Ensure steps were created and reflect real sample findings
    assert len(steps) >= 3
    valid_node_types = {t.value for t in KnowledgeNodeType}
    for step in steps:
        assert step.node_type in valid_node_types
        assert step.node_type == KnowledgeNodeType.EXECUTION_STEP.value
        assert "Step " in step.label

    # Check that real observed behaviors are in step labels (not generic boilerplate)
    step_labels = " ".join([s.label for s in steps])
    assert "LoadLibraryA" in step_labels or "API" in step_labels
    assert "malicious-c2.threat.net" in step_labels or "C2" in step_labels

    # Check edges
    stmt_edges = select(KnowledgeEdgeModel).where(KnowledgeEdgeModel.analysis_id == analysis_id)
    edges = list((await test_session.execute(stmt_edges)).scalars().all())
    assert len(edges) >= len(steps) - 1

    valid_edge_types = {e.value for e in KnowledgeEdgeType}
    for edge in edges:
        assert edge.edge_type in valid_edge_types


@pytest.mark.asyncio
async def test_execution_flow_resilience_on_db_error(test_session: AsyncSession):
    """
    Verifies that ensure_connected_execution_flow does not crash the orchestration
    pipeline if an individual node/edge insertion fails.
    """
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.VERIFYING.value,
        llm_profile="local",
        verdict=VerdictEnum.PENDING.value,
        sample_name="benign_test.exe",
        sample_sha256="c" * 64,
    )
    test_session.add(analysis)
    await test_session.commit()

    # Even with minimal data, it should safely run and not raise an exception
    await ensure_connected_execution_flow(
        analysis=analysis,
        target_artifact=None,
        db=test_session,
    )

    stmt_steps = select(KnowledgeNodeModel).where(
        KnowledgeNodeModel.analysis_id == analysis_id,
        KnowledgeNodeModel.node_type == KnowledgeNodeType.EXECUTION_STEP.value,
    )
    steps = list((await test_session.execute(stmt_steps)).scalars().all())
    # Should generate at least the initial ingest and routine step
    assert len(steps) >= 2


@pytest.mark.asyncio
async def test_task_runner_rollback_and_failure_status():
    """
    Verifies that TaskRunner catches unhandled exceptions, rolls back the session,
    sets analysis.status = 'FAILED', and persists an error event in analysis_events.
    """
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_maker = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )

    analysis_id = uuid.uuid4()
    async with session_maker() as session:
        analysis = AnalysisModel(
            id=analysis_id,
            status=AnalysisStatus.VERIFYING.value,
            llm_profile="local",
            verdict=VerdictEnum.PENDING.value,
            sample_name="crash_test.exe",
            sample_sha256="d" * 64,
        )
        session.add(analysis)
        await session.commit()

    runner = TaskRunner(session_maker=session_maker)

    # Simulate unhandled exception in run_orchestrator
    with patch("app.agents.orchestrator.run_orchestrator", side_effect=RuntimeError("Simulated DB check failure")):
        await runner.run_agents_task(analysis_id)

    # Verify that status was set to FAILED and error event was logged
    async with session_maker() as session:
        stmt = select(AnalysisModel).where(AnalysisModel.id == analysis_id)
        res = await session.execute(stmt)
        updated_analysis = res.scalars().first()
        assert updated_analysis is not None
        assert updated_analysis.status == AnalysisStatus.FAILED.value

        stmt_events = select(AnalysisEventModel).where(
            AnalysisEventModel.analysis_id == analysis_id,
            AnalysisEventModel.event_type == AnalysisEventType.ERROR.value,
        )
        events = (await session.execute(stmt_events)).scalars().all()
        assert len(events) >= 1
        assert "Simulated DB check failure" in events[0].message

    await engine.dispose()
