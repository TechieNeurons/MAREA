"""
Unit tests for GhidraBridge worker.
"""

import pytest
import pytest_asyncio
import uuid
from pathlib import Path
import httpx
from unittest.mock import patch, AsyncMock

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from app.db.orm import Base, ArtifactModel, AnalysisModel, GhidraAnnotationModel, KnowledgeNodeModel
from app.db.models import AnalysisStatus, VerdictEnum, ArtifactEdgeType
from app.workers.ghidra_bridge import GhidraBridge, GhidraBridgeError

@pytest_asyncio.fixture
async def test_db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    TestSession = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with TestSession() as session:
        yield session
    await engine.dispose()

@pytest.mark.asyncio
async def test_ghidra_bridge_list_functions(test_db_session):
    bridge = GhidraBridge(db=test_db_session)
    
    analysis = AnalysisModel(id=uuid.uuid4(), status=AnalysisStatus.ANALYZING.value, llm_profile="local", verdict=VerdictEnum.PENDING.value, sample_name="a.exe", sample_sha256="a"*64)
    test_db_session.add(analysis)
    
    root_art = ArtifactModel(analysis_id=analysis.id, artifact_index=0, sha256="b"*64, md5="c"*32, size_bytes=100, storage_path="/dev/null", edge_type=ArtifactEdgeType.ROOT.value)
    test_db_session.add(root_art)
    await test_db_session.commit()
    await test_db_session.refresh(root_art)
    
    # Mock httpx.AsyncClient.post
    mock_request = httpx.Request("POST", "http://ghidra-worker:8001/tools/list-functions")
    mock_response = httpx.Response(200, json={"functions": [{"name": "entry", "address": "0x400000"}]}, request=mock_request)
    
    with patch("httpx.AsyncClient.post", return_value=mock_response):
        funcs = await bridge.list_functions(analysis.id, root_art.id)
        assert len(funcs) == 1
        assert funcs[0]["name"] == "entry"

@pytest.mark.asyncio
async def test_ghidra_bridge_annotate_and_export(test_db_session):
    bridge = GhidraBridge(db=test_db_session)
    
    analysis = AnalysisModel(id=uuid.uuid4(), status=AnalysisStatus.ANALYZING.value, llm_profile="local", verdict=VerdictEnum.PENDING.value, sample_name="a.exe", sample_sha256="a"*64)
    test_db_session.add(analysis)
    
    root_art = ArtifactModel(analysis_id=analysis.id, artifact_index=0, sha256="b"*64, md5="c"*32, size_bytes=100, storage_path="/dev/null", edge_type=ArtifactEdgeType.ROOT.value)
    test_db_session.add(root_art)
    await test_db_session.commit()
    await test_db_session.refresh(root_art)
    
    # Mock httpx.AsyncClient.post
    mock_request = httpx.Request("POST", "http://ghidra-worker:8001/tools/annotate-and-export")
    mock_response = httpx.Response(200, json={"gzf_path": "/app/quarantine/exports/xxx.gzf"}, request=mock_request)
    
    annotations = [
        {"type": "RENAME_FUNCTION", "address": "0x401000", "value": "decode_loop"}
    ]
    
    with patch("httpx.AsyncClient.post", return_value=mock_response):
        res = await bridge.annotate_and_export(analysis.id, root_art.id, annotations)
        assert res["gzf_path"] == "/app/quarantine/exports/xxx.gzf"
        assert res["annotations_applied"] == 1
        
    # Check DB
    from sqlalchemy import select
    stmt = select(GhidraAnnotationModel)
    anns = (await test_db_session.execute(stmt)).scalars().all()
    assert len(anns) == 1
    assert anns[0].target_name == "decode_loop"
    
    stmt2 = select(KnowledgeNodeModel)
    kns = (await test_db_session.execute(stmt2)).scalars().all()
    assert len(kns) == 1
    assert kns[0].label == "decode_loop"
    assert kns[0].node_type == "Function"


@pytest.mark.asyncio
async def test_ghidra_worker_live_smoke(test_db_session):
    """Smoke test against the live ghidra-worker container if reachable."""
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get("http://ghidra-worker:8001/health")
            if resp.status_code != 200:
                pytest.skip("ghidra-worker not reachable")
    except Exception:
        pytest.skip("ghidra-worker not reachable")

    from tests.test_triage import build_synthetic_pe
    from app.services.quarantine import quarantine_service

    pe_data = build_synthetic_pe()
    q_res = quarantine_service.quarantine_bytes(pe_data, original_filename="live_ghidra_test.exe")

    # Ensure binary is in shared /app/quarantine volume for ghidra-worker
    shared_quarantine = Path("/app/quarantine")
    shared_file = shared_quarantine / f"{q_res.sha256}.bin"
    if shared_quarantine.exists():
        shared_file.write_bytes(pe_data)

    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.ANALYZING.value,
        llm_profile="local",
        verdict=VerdictEnum.PENDING.value,
        sample_name="live_ghidra_test.exe",
        sample_sha256=q_res.sha256,
    )
    test_db_session.add(analysis)

    art = ArtifactModel(
        analysis_id=analysis_id,
        artifact_index=0,
        sha256=q_res.sha256,
        md5=q_res.md5,
        size_bytes=q_res.size_bytes,
        storage_path=str(shared_file) if shared_file.exists() else q_res.storage_path,
        edge_type=ArtifactEdgeType.ROOT.value,
    )
    test_db_session.add(art)
    await test_db_session.commit()
    await test_db_session.refresh(art)

    try:
        bridge = GhidraBridge(db=test_db_session, base_url="http://ghidra-worker:8001")
        res = await bridge.read_bytes(analysis_id, art.id, address_or_offset="0x0", size=4)
        assert "hex" in res
        assert res["hex"].startswith("4d5a")  # "MZ" header in hex
    finally:
        if shared_file.exists():
            shared_file.unlink(missing_ok=True)
