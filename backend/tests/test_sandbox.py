"""
Unit tests for PythonSandboxWorker.
Validates isolated execution and extraction of decoded payload.
"""

import asyncio
import io
import pytest
import pytest_asyncio
import tempfile
import uuid
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from app.db.orm import Base, ArtifactModel, AnalysisModel
from app.db.models import AnalysisStatus, VerdictEnum, ArtifactEdgeType
from app.workers.python_sandbox import PythonSandboxWorker
from app.services.quarantine import quarantine_service

@pytest_asyncio.fixture
async def test_db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    TestSession = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with TestSession() as session:
        yield session
    await engine.dispose()

@pytest.fixture
def temp_quarantine():
    temp_dir = Path(tempfile.mkdtemp(prefix="marea_sandbox_test_"))
    original_dir = quarantine_service.storage_dir
    quarantine_service.storage_dir = temp_dir
    yield temp_dir
    quarantine_service.storage_dir = original_dir

@pytest.mark.asyncio
async def test_sandbox_worker_execution(test_db_session, temp_quarantine):
    """
    Test PythonSandboxWorker's execution logic without invoking real docker commands.
    We will mock the asyncio.create_subprocess_exec call to simulate successful execution.
    """
    worker = PythonSandboxWorker(db=test_db_session)
    analysis_id = uuid.uuid4()
    
    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.ANALYZING.value,
        llm_profile="local",
        verdict=VerdictEnum.PENDING.value,
        sample_name="xor_packed.bin",
        sample_sha256="a" * 64
    )
    test_db_session.add(analysis)
    
    q_res = quarantine_service.quarantine_bytes(b"\x11\x22\x33\x44" * 10, original_filename="xor_packed.bin")
    
    root_art = ArtifactModel(
        analysis_id=analysis_id,
        artifact_index=0,
        sha256=q_res.sha256,
        md5=q_res.md5,
        size_bytes=q_res.size_bytes,
        storage_path=q_res.storage_path,
        edge_type=ArtifactEdgeType.ROOT.value
    )
    test_db_session.add(root_art)
    await test_db_session.commit()
    await test_db_session.refresh(root_art)
    
    script_code = "print('decoding'); with open('/out/decoded.bin', 'wb') as f: f.write(b'decrypted_payload')"
    
    # Mock subprocess to simulate docker writing to /out/decoded.bin
    import unittest.mock
    
    class MockProcess:
        returncode = 0
        async def communicate(self):
            # Create the file in out_path like docker would
            for child in Path(tempfile.gettempdir()).glob("marea_sandbox_out_*"):
                (child / "decoded.bin").write_bytes(b"decrypted_payload")
            return b"decoding", b""

    with unittest.mock.patch("asyncio.create_subprocess_exec", return_value=MockProcess()):
        res = await worker.execute_script(
            analysis_id=analysis.id,
            artifact_id=root_art.id,
            script_code=script_code,
            offset=0
        )
        
    assert res["success"] is True
    assert res["stdout"] == "decoding"
    assert res["spawned_artifact_id"] is not None


@pytest.mark.asyncio
async def test_sandbox_worker_timeout(test_db_session, temp_quarantine):
    """Test PythonSandboxWorker handles timeout safely."""
    worker = PythonSandboxWorker(db=test_db_session)
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.ANALYZING.value,
        llm_profile="local",
        verdict=VerdictEnum.PENDING.value,
        sample_name="slow.bin",
        sample_sha256="s" * 64,
    )
    test_db_session.add(analysis)
    q_res = quarantine_service.quarantine_bytes(b"data", original_filename="slow.bin")
    root_art = ArtifactModel(
        analysis_id=analysis_id,
        artifact_index=0,
        sha256=q_res.sha256,
        md5=q_res.md5,
        size_bytes=q_res.size_bytes,
        storage_path=q_res.storage_path,
        edge_type=ArtifactEdgeType.ROOT.value,
    )
    test_db_session.add(root_art)
    await test_db_session.commit()
    await test_db_session.refresh(root_art)

    import unittest.mock

    class MockSlowProcess:
        def __init__(self):
            self.killed = False

        def kill(self):
            self.killed = True

        async def communicate(self):
            if not self.killed:
                raise asyncio.TimeoutError()
            return b"", b"Process killed after timeout."

    with unittest.mock.patch("asyncio.create_subprocess_exec", return_value=MockSlowProcess()):
        res = await worker.execute_script(
            analysis_id=analysis_id,
            artifact_id=root_art.id,
            script_code="while True: pass",
        )
    assert res["success"] is False
    assert "timeout" in res["stderr"].lower()


@pytest.mark.asyncio
async def test_sandbox_worker_syntax_error(test_db_session, temp_quarantine):
    """Test PythonSandboxWorker captures script syntax errors and stderr."""
    worker = PythonSandboxWorker(db=test_db_session)
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.ANALYZING.value,
        llm_profile="local",
        verdict=VerdictEnum.PENDING.value,
        sample_name="err.bin",
        sample_sha256="e" * 64,
    )
    test_db_session.add(analysis)
    q_res = quarantine_service.quarantine_bytes(b"data", original_filename="err.bin")
    root_art = ArtifactModel(
        analysis_id=analysis_id,
        artifact_index=0,
        sha256=q_res.sha256,
        md5=q_res.md5,
        size_bytes=q_res.size_bytes,
        storage_path=q_res.storage_path,
        edge_type=ArtifactEdgeType.ROOT.value,
    )
    test_db_session.add(root_art)
    await test_db_session.commit()
    await test_db_session.refresh(root_art)

    import unittest.mock

    class MockErrProcess:
        returncode = 1
        async def communicate(self):
            return b"", b"SyntaxError: invalid syntax"

    with unittest.mock.patch("asyncio.create_subprocess_exec", return_value=MockErrProcess()):
        res = await worker.execute_script(
            analysis_id=analysis_id,
            artifact_id=root_art.id,
            script_code="def broken(",
        )
    assert res["success"] is False
    assert "syntaxerror" in res["stderr"].lower()
    assert res["spawned_artifact_id"] is None
