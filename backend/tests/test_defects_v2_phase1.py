"""
Offline unit and integration tests for V2 Phase 1 defect fixes:
- analysis_events persistence & API
- decompiled_functions persistence & API
- GET /api/v1/analyses verdict serialization
- Domain IOC regex filtering (rejecting namespaces like System.IO, MyApplication.app)
- Mermaid diagram validator and deterministic fallback builder
- Ghidra .gzf export path resolution for child artifacts
"""

import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents.orchestrator import (
    EventRecorder,
    sanitize_or_build_mermaid_diagram,
)
from app.db.database import get_db
from app.db.models import (
    AnalysisStatus,
    ArtifactEdgeType,
    VerdictEnum,
)
from app.db.orm import (
    AnalysisEventModel,
    AnalysisModel,
    ArtifactModel,
    Base,
    DecompiledFunctionModel,
    ReportModel,
)
from app.main import app
from app.services.quarantine import quarantine_service
from app.triage.signatures import is_valid_ioc_domain


@pytest.fixture
def test_quarantine_dir():
    temp_dir = Path(tempfile.mkdtemp(prefix="marea_defect_quarantine_"))
    orig_dir = quarantine_service.storage_dir
    quarantine_service.storage_dir = temp_dir
    yield temp_dir
    quarantine_service.storage_dir = orig_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest_asyncio.fixture
async def test_db_session():
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async_session = async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async with async_session() as session:
        yield session

    await test_engine.dispose()


@pytest_asyncio.fixture
async def client(test_db_session):
    async def override_get_db():
        yield test_db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac
    app.dependency_overrides.clear()


# ==============================================================================
# 1. Tightened Domain Regex Tests
# ==============================================================================

def test_domain_filtering_rejects_namespaces_and_code_identifiers():
    """Validates that .NET namespaces, bundle names, and code files are not treated as domain IOCs."""
    false_positives = [
        "System.IO",
        "System.Net",
        "System.Core",
        "System.Drawing",
        "System.Windows.Forms",
        "Microsoft.Win32",
        "MyApplication.app",
        "SomeApp.app",
        "Newtonsoft.Json",
        "mscorlib.dll",
        "payload.exe",
        "settings.config",
        "data.json",
        "schema.xml",
        "symbols.pdb",
    ]
    for fp in false_positives:
        assert not is_valid_ioc_domain(fp), f"Expected '{fp}' to be rejected as a domain IOC"


def test_domain_filtering_accepts_valid_external_domains():
    """Validates that genuine threat infrastructure domains are preserved."""
    valid_domains = [
        "c2.m.wellwin68.com",
        "api.telegram.org",
        "pastebin.com",
        "evil-infrastructure.xyz",
        "update-service.cc",
        "malware-host.ru",
        "beacon.top",
    ]
    for dom in valid_domains:
        assert is_valid_ioc_domain(dom), f"Expected '{dom}' to be accepted as a valid domain IOC"


# ==============================================================================
# 2. Mermaid Diagram Fallback & Sanitization Tests
# ==============================================================================

def test_mermaid_fallback_and_sanitization():
    """Validates Mermaid diagram sanitization of unquoted brackets and sequential fallback generation."""
    analysis = AnalysisModel(
        id=uuid.uuid4(),
        sample_name="sample.exe",
        sample_sha256="a" * 64,
        status="ANALYZING",
    )
    tactics = [{"tactic": "Execution", "technique_id": "T1059.001"}]
    iocs = [{"type": "Domain", "value": "c2.m.wellwin68.com"}]

    # Case A: Malformed or missing diagram -> deterministic fallback
    fallback = sanitize_or_build_mermaid_diagram(None, analysis, None, tactics, iocs)
    assert fallback.startswith("flowchart TD")
    assert "1. Ingestion & Triage" in fallback
    assert "c2.m.wellwin68.com" in fallback

    # Case B: Unquoted parentheses inside node labels -> properly quoted
    raw_mermaid = "flowchart TD\n    A[Resolve API (LoadLibrary)] --> B[Spawn Process]"
    sanitized = sanitize_or_build_mermaid_diagram(raw_mermaid, analysis, None, tactics, iocs)
    assert 'A["Resolve API (LoadLibrary)"]' in sanitized
    assert 'B["Spawn Process"]' in sanitized


# ==============================================================================
# 3. Persistent Agent Events Trace Tests
# ==============================================================================

@pytest.mark.asyncio
async def test_analysis_events_persistence_and_api(test_db_session: AsyncSession, client: AsyncClient):
    """Validates persisting sequential agent events and retrieving them via GET /api/v1/analyses/{id}/events."""
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status="ANALYZING",
        sample_name="test_sample.exe",
        sample_sha256="b" * 64,
    )
    test_db_session.add(analysis)
    await test_db_session.commit()

    recorder = EventRecorder(analysis_id=analysis_id, db=test_db_session)
    await recorder.init_seq()

    await recorder.emit("status_change", "", "Analysis started", {"status": "ANALYZING"})
    await recorder.emit("agent_step", "Planner", "Planning turn 1/6", {"turn": 1})
    await recorder.emit("tool_call", "GhidraWorker", "Calling decompile_function", {"tool": "decompile_function"})
    await recorder.emit("tool_result", "GhidraWorker", "Decompiled main", {"tool": "decompile_function", "output": "void main() {}"})

    # Fetch via API
    resp = await client.get(f"/api/v1/analyses/{analysis_id}/events")
    assert resp.status_code == 200
    events = resp.json()
    assert len(events) == 4
    assert [e["seq"] for e in events] == [1, 2, 3, 4]
    assert events[0]["event_type"] == "status_change"
    assert events[1]["agent"] == "Planner"
    assert events[2]["event_type"] == "tool_call"
    assert events[3]["event_type"] == "tool_result"


# ==============================================================================
# 4. Decompiled Functions Persistence and API Tests
# ==============================================================================

@pytest.mark.asyncio
async def test_decompiled_functions_persistence_and_api(test_db_session: AsyncSession, client: AsyncClient):
    """Validates storing decompiled functions and querying them via dedicated and detail endpoints."""
    analysis_id = uuid.uuid4()
    artifact_id = uuid.uuid4()

    analysis = AnalysisModel(
        id=analysis_id,
        status="COMPLETED",
        sample_name="packed_sample.exe",
        sample_sha256="c" * 64,
    )
    artifact = ArtifactModel(
        id=artifact_id,
        analysis_id=analysis_id,
        artifact_index=0,
        sha256="c" * 64,
        md5="0" * 32,
        size_bytes=1024,
        storage_path="/tmp/c_sample.bin",
        file_type="PE32+ executable",
        edge_type="ROOT",
    )
    test_db_session.add(analysis)
    test_db_session.add(artifact)
    await test_db_session.commit()

    func1 = DecompiledFunctionModel(
        analysis_id=analysis_id,
        artifact_id=artifact_id,
        address="0x140001000",
        original_name="entry",
        ai_name="main_entrypoint",
        language="c",
        source_code="void entry() { ExitProcess(0); }",
        ai_summary="Entry point initializes process and exits",
        importance_score=90,
        is_entry_or_main=True,
    )
    func2 = DecompiledFunctionModel(
        analysis_id=analysis_id,
        artifact_id=artifact_id,
        address="0x140002500",
        original_name="FUN_140002500",
        ai_name="decrypt_payload",
        language="c",
        source_code="void decrypt_payload(char* buf) { for(int i=0;i<10;i++) buf[i]^=0x5a; }",
        ai_summary="Performs XOR decryption of embedded payload",
        importance_score=85,
        is_entry_or_main=False,
    )
    test_db_session.add(func1)
    test_db_session.add(func2)
    await test_db_session.commit()

    # Query dedicated functions endpoint
    resp = await client.get(f"/api/v1/analyses/{analysis_id}/functions")
    assert resp.status_code == 200
    functions = resp.json()
    assert len(functions) == 2
    assert functions[0]["address"] == "0x140001000"
    assert functions[0]["ai_name"] == "main_entrypoint"
    assert functions[0]["is_entry_or_main"] is True
    assert functions[1]["ai_name"] == "decrypt_payload"

    # Query analysis detail endpoint
    detail_resp = await client.get(f"/api/v1/analyses/{analysis_id}")
    assert detail_resp.status_code == 200
    detail_data = detail_resp.json()
    assert "decompiled_functions" in detail_data
    assert len(detail_data["decompiled_functions"]) == 2


# ==============================================================================
# 5. List Analyses Returns Populated Verdict Tests
# ==============================================================================

@pytest.mark.asyncio
async def test_list_analyses_verdict_serialization(test_db_session: AsyncSession, client: AsyncClient):
    """Validates that GET /api/v1/analyses returns populated verdict and confidence_score."""
    analysis_id = uuid.uuid4()
    analysis = AnalysisModel(
        id=analysis_id,
        status="COMPLETED",
        verdict=VerdictEnum.MALICIOUS.value,
        confidence_score=0.9500,
        sample_name="trojan.exe",
        sample_sha256="d" * 64,
    )
    test_db_session.add(analysis)
    await test_db_session.commit()

    resp = await client.get("/api/v1/analyses")
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) >= 1
    matched = next((item for item in items if item["analysis_id"] == str(analysis_id)), None)
    assert matched is not None
    assert matched["verdict"] == "MALICIOUS"
    assert matched["confidence_score"] == pytest.approx(0.95, rel=1e-2)


# ==============================================================================
# 6. Ghidra .gzf Download Path Resolution Tests
# ==============================================================================

@pytest.mark.asyncio
async def test_ghidra_gzf_export_path_resolution(
    test_db_session: AsyncSession,
    client: AsyncClient,
    test_quarantine_dir: Path,
):
    """Validates that .gzf export path is resolved for child executable artifact."""
    analysis_id = uuid.uuid4()
    root_art_id = uuid.uuid4()
    child_art_id = uuid.uuid4()

    analysis = AnalysisModel(
        id=analysis_id,
        status="COMPLETED",
        verdict="MALICIOUS",
        confidence_score=0.90,
        sample_name="archive.zip",
        sample_sha256="e" * 64,
    )
    root_artifact = ArtifactModel(
        id=root_art_id,
        analysis_id=analysis_id,
        artifact_index=0,
        sha256="e" * 64,
        md5="1" * 32,
        size_bytes=2048,
        storage_path="/tmp/archive.zip",
        file_type="Zip archive data",
        edge_type=ArtifactEdgeType.ROOT.value,
    )

    exports_dir = test_quarantine_dir / "exports"
    exports_dir.mkdir(parents=True, exist_ok=True)
    gzf_file = exports_dir / f"{analysis_id}_1.gzf"
    gzf_file.write_bytes(b"GZFPACKDATA")

    child_artifact = ArtifactModel(
        id=child_art_id,
        analysis_id=analysis_id,
        artifact_index=1,
        sha256="f" * 64,
        md5="2" * 32,
        size_bytes=1024,
        storage_path="/tmp/extracted.exe",
        file_type="PE32+ executable",
        edge_type=ArtifactEdgeType.EXTRACTED_FROM_ARCHIVE.value,
        metadata_json={"gzf_export_path": str(gzf_file)},
    )

    test_db_session.add_all([analysis, root_artifact, child_artifact])
    await test_db_session.commit()

    # Query with exact child artifact id
    resp = await client.get(f"/api/v1/analyses/{analysis_id}/artifacts/{child_art_id}/ghidra-gzf")
    assert resp.status_code == 200
    assert resp.content == b"GZFPACKDATA"

    # Query with root artifact id (fallback to child gzf in exports directory)
    resp_root = await client.get(f"/api/v1/analyses/{analysis_id}/artifacts/{root_art_id}/ghidra-gzf")
    assert resp_root.status_code == 200
    assert resp_root.content == b"GZFPACKDATA"
