"""
Unit and regression tests for MAREA V2 Phase 3:
- Fix chk_analysis_event_type & audit of emitted event types ('agent_log', 'agent_step', etc.)
- EventRecorder defensive handling: remap unknown event types & swallow telemetry persistence failures
- DetectionEngineer event emission compliance
- TransformWorker primary artifact targeting when root is a ZIP archive
- TransformWorker execution without 64-byte truncation when length is omitted
"""

import json
import uuid
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents.detection_engineer import run_detection_engineer
from app.agents.orchestrator import (
    ALLOWED_EVENT_TYPES,
    EventRecorder,
    _execute_transform_worker,
    select_primary_target_artifact,
)
from app.db.models import (
    AnalysisEventType,
    AnalysisStatus,
    ArtifactEdgeType,
    LLMProfile,
    VerdictEnum,
)
from app.db.orm import (
    AnalysisEventModel,
    AnalysisModel,
    ArtifactModel,
    Base,
)


@pytest_asyncio.fixture
async def test_db_session():
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    async with session_factory() as session:
        yield session

    await test_engine.dispose()


# ==============================================================================
# 1. chk_analysis_event_type & Allowed Event Types Tests
# ==============================================================================

def test_analysis_event_types_enum_and_allowed_set():
    """Verifies that AnalysisEventType includes all standard types plus agent_log."""
    expected_types = {
        "status_change",
        "agent_step",
        "agent_output",
        "agent_log",
        "tool_call",
        "tool_result",
        "error",
    }
    actual_enum_types = {e.value for e in AnalysisEventType}
    assert expected_types.issubset(actual_enum_types)
    assert expected_types == ALLOWED_EVENT_TYPES


@pytest.mark.asyncio
async def test_event_recorder_accepts_agent_log_and_agent_step(test_db_session: AsyncSession):
    """Verifies that EventRecorder correctly persists agent_log and agent_step."""
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status="ANALYZING",
        sample_name="sample.exe",
        sample_sha256="1" * 64,
    )
    test_db_session.add(analysis)
    await test_db_session.commit()

    recorder = EventRecorder(analysis_id=analysis_id, db=test_db_session)
    await recorder.init_seq()

    # Emit standard step
    await recorder.emit("agent_step", "DetectionEngineer", "Analyzing YARA patterns", {"info": "step 1"})
    # Emit agent_log
    await recorder.emit("agent_log", "DetectionEngineer", "Synthesizing detection rules", {"info": "log 1"})

    from sqlalchemy import select
    stmt = select(AnalysisEventModel).where(AnalysisEventModel.analysis_id == analysis_id).order_by(AnalysisEventModel.seq)
    res = await test_db_session.execute(stmt)
    events = res.scalars().all()

    assert len(events) == 2
    assert events[0].event_type == "agent_step"
    assert events[0].agent == "DetectionEngineer"
    assert events[1].event_type == "agent_log"
    assert events[1].agent == "DetectionEngineer"


@pytest.mark.asyncio
async def test_event_recorder_remaps_unknown_event_type(test_db_session: AsyncSession):
    """Verifies that unknown event types are defensively remapped to 'agent_step' with a warning."""
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status="ANALYZING",
        sample_name="sample.exe",
        sample_sha256="2" * 64,
    )
    test_db_session.add(analysis)
    await test_db_session.commit()

    recorder = EventRecorder(analysis_id=analysis_id, db=test_db_session)
    await recorder.init_seq()

    # Emit an unknown/legacy event type
    await recorder.emit("unknown_custom_telemetry", "CustomWorker", "Some custom notice", {"custom_data": 42})

    from sqlalchemy import select
    stmt = select(AnalysisEventModel).where(AnalysisEventModel.analysis_id == analysis_id)
    res = await test_db_session.execute(stmt)
    event = res.scalars().first()

    assert event is not None
    assert event.event_type == "agent_step"
    assert event.agent == "CustomWorker"
    assert event.payload.get("original_event_type") == "unknown_custom_telemetry"


@pytest.mark.asyncio
async def test_event_recorder_swallows_db_commit_failure(test_db_session: AsyncSession):
    """Verifies that if db.commit() raises an exception, EventRecorder does not crash the pipeline."""
    analysis_id = uuid.uuid4()
    recorder = EventRecorder(analysis_id=analysis_id, db=test_db_session)

    with patch.object(test_db_session, "commit", side_effect=Exception("Simulated CheckViolationError")):
        # Must not raise an exception
        await recorder.emit("agent_step", "DetectionEngineer", "This must not crash the caller", {})


# ==============================================================================
# 2. DetectionEngineer Event Emission Compliance Tests
# ==============================================================================

@pytest.mark.asyncio
async def test_detection_engineer_emitted_events_are_valid(test_db_session: AsyncSession):
    """Verifies that DetectionEngineer emits valid event types recognized by EventRecorder."""
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status="ANALYZING",
        sample_name="trojan.exe",
        sample_sha256="3" * 64,
    )
    test_db_session.add(analysis)
    await test_db_session.commit()

    recorder = EventRecorder(analysis_id=analysis_id, db=test_db_session)
    await recorder.init_seq()

    # Mock call_llm to return a valid detection rules output
    mock_llm_response = {
        "yara": {
            "applicable": True,
            "reason": "Clear malicious strings found",
            "rule": 'rule TestRule { strings: $a = "malware" condition: $a }',
        },
        "sigma": {"applicable": False, "reason": "No behavioral events", "rule": None},
        "edr": {"applicable": False, "reason": "No injection", "rule": None},
        "suricata": {"applicable": False, "reason": "No network IOCs", "rule": None},
        "waf": {"applicable": False, "reason": "No network IOCs", "rule": None},
    }

    class MockArtifact:
        def __init__(self):
            self.id = uuid.uuid4()
            self.storage_path = ""
            self.data = b"sample content containing malware string"

    with patch("app.agents.detection_engineer.call_llm", return_value=mock_llm_response):
        rules = await run_detection_engineer(
            analysis=analysis,
            verdict=VerdictEnum.MALICIOUS.value,
            confidence=0.95,
            triage_summary={},
            tactics_techniques=[],
            indicators_of_compromise=[],
            knowledge_nodes=[],
            profile=LLMProfile.LOCAL,
            recorder=recorder,
            artifacts=[MockArtifact()],
        )

    assert rules is not None

    from sqlalchemy import select
    stmt = select(AnalysisEventModel).where(AnalysisEventModel.analysis_id == analysis_id).order_by(AnalysisEventModel.seq)
    res = await test_db_session.execute(stmt)
    events = res.scalars().all()

    assert len(events) >= 2
    for ev in events:
        assert ev.event_type in ALLOWED_EVENT_TYPES
        assert ev.agent == "DetectionEngineer"


# ==============================================================================
# 3. TransformWorker Target Artifact Selection Tests (ZIP containing .NET .exe)
# ==============================================================================

def test_select_primary_target_artifact_when_root_is_zip_with_dotnet_child():
    """
    Verifies that when ROOT is a ZIP archive containing an extracted .NET .exe,
    select_primary_target_artifact returns the extracted .NET child artifact, NEVER the ZIP.
    """
    zip_id = uuid.uuid4()
    dotnet_child_id = uuid.uuid4()

    root_zip = ArtifactModel(
        id=zip_id,
        artifact_index=0,
        parent_artifact_id=None,
        edge_type="ROOT",
        file_type="ZIP Archive / Office OpenXML / APK",
        mime_type="application/zip",
        triage_metadata={"format": "ZIP"},
        metadata_json={"original_filename": "payload_bundle.zip"},
    )

    dotnet_child = ArtifactModel(
        id=dotnet_child_id,
        artifact_index=1,
        parent_artifact_id=zip_id,
        edge_type=ArtifactEdgeType.EXTRACTED_FROM_ARCHIVE.value,
        file_type="PE32/PE32+ Executable or DLL",
        mime_type="application/x-dosexec",
        triage_metadata={"format": "PE", "format_details": {"is_dotnet": True}},
        metadata_json={"original_filename": "ManagedPayload.exe"},
    )

    artifacts = [root_zip, dotnet_child]
    selected = select_primary_target_artifact(artifacts)

    assert selected is not None
    assert selected.id == dotnet_child_id
    assert selected.id != zip_id


def test_select_primary_target_artifact_with_any_child_when_non_executable():
    """
    Verifies that when ROOT is an archive, if children exist, it never falls back
    to returning the archive container.
    """
    zip_id = uuid.uuid4()
    script_child_id = uuid.uuid4()

    root_zip = ArtifactModel(
        id=zip_id,
        artifact_index=0,
        file_type="ZIP Archive",
        mime_type="application/zip",
        triage_metadata={"format": "ZIP"},
        metadata_json={"original_filename": "archive.zip"},
    )

    script_child = ArtifactModel(
        id=script_child_id,
        artifact_index=1,
        parent_artifact_id=zip_id,
        file_type="PowerShell Script",
        mime_type="text/plain",
        triage_metadata={"format": "SCRIPT"},
        metadata_json={"original_filename": "dropper.ps1"},
    )

    selected = select_primary_target_artifact([root_zip, script_child])
    assert selected is not None
    assert selected.id == script_child_id


# ==============================================================================
# 4. TransformWorker 64-byte Truncation Bug Fix Tests
# ==============================================================================

@pytest.mark.asyncio
async def test_transform_worker_does_not_truncate_to_64_bytes_when_length_omitted(test_db_session: AsyncSession):
    """
    Verifies that when TransformWorker calls execute_python_script without specifying 'length',
    the orchestrator does NOT truncate to 64 bytes (passes length=None to execute_script).
    """
    analysis_id = uuid.uuid4()
    artifact_id = uuid.uuid4()

    mock_sandbox = AsyncMock()
    mock_sandbox.execute_script = AsyncMock(return_value={
        "success": True,
        "stdout": "Decoded 4096 bytes successfully",
        "spawned_artifact_id": None,
    })

    from app.agents.llm_client import LLMMessage

    # Simulate LLM tool call with script_code but NO length provided
    tool_call_without_length = {
        "function": {
            "name": "execute_python_script",
            "arguments": json.dumps({
                "script_code": "with open('/in/slice.bin', 'rb') as f: data = f.read()\nprint(len(data))",
                "offset": "0x0",
            }),
        }
    }
    mock_llm_response = LLMMessage(
        role="assistant",
        content="Executing decryption script...",
        tool_calls=[tool_call_without_length],
    )

    with patch("app.agents.orchestrator.call_llm", return_value=mock_llm_response):
        res = await _execute_transform_worker(
            analysis_id=analysis_id,
            artifact_id=artifact_id,
            instruction="Decode embedded byte stream",
            target="0x0",
            profile=LLMProfile.LOCAL,
            sandbox_worker=mock_sandbox,
            db=test_db_session,
            triage_summary={},
            recorder=None,
        )

    assert res["status"] == "ok"
    mock_sandbox.execute_script.assert_awaited_once()
    _, call_kwargs = mock_sandbox.execute_script.call_args
    # Crucial assertion: length must be None (read to EOF), NOT 64!
    assert call_kwargs["length"] is None
    assert call_kwargs["offset"] == 0
