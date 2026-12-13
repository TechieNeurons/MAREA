"""
Integration tests for MAREA Ingestion API, Dual-Graph Queries, and Health.
Uses an in-memory SQLite async engine to validate full request/response lifecycles.
"""

import io
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.routes import build_artifact_tree
from app.config import settings
from app.db.database import get_db
from app.db.models import (
    AnalysisStatus,
    AnnotationStatus,
    ArtifactEdgeType,
    GhidraAnnotationType,
    KnowledgeNodeType,
    VerdictEnum,
)
from app.db.orm import (
    AnalysisModel,
    ArtifactModel,
    Base,
    GhidraAnnotationModel,
    KnowledgeNodeModel,
    ReportModel,
)
from app.main import app
from app.services.quarantine import quarantine_service
from app.services.task_runner import task_runner


@pytest.fixture
def test_quarantine_dir():
    temp_dir = Path(tempfile.mkdtemp(prefix="marea_api_quarantine_"))
    original_dir = quarantine_service.storage_dir
    quarantine_service.storage_dir = temp_dir
    yield temp_dir
    quarantine_service.storage_dir = original_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


@pytest_asyncio.fixture
async def test_db_session():
    # Use SQLite in-memory for testing
    test_engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        echo=False,
    )

    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    TestSession = async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )

    async def override_get_db():
        async with TestSession() as session:
            try:
                yield session
            except Exception:
                await session.rollback()
                raise
            finally:
                await session.close()

    app.dependency_overrides[get_db] = override_get_db
    task_runner.session_maker = TestSession

    yield

    task_runner.session_maker = None
    app.dependency_overrides.clear()
    await test_engine.dispose()


@pytest.mark.asyncio
async def test_health_endpoint(test_db_session, test_quarantine_dir):
    """Test /health endpoint returns healthy status."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["version"] == "1.0.0"
        assert data["quarantine_storage_ok"] is True


@pytest.mark.asyncio
async def test_ingest_sample_and_retrieve_analysis(test_db_session, test_quarantine_dir):
    """Test full upload flow: POST /api/v1/analyses then GET /api/v1/analyses/{id}."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        sample_content = b"MZ\x90\x00\x03\x00SampleMalwareBinaryContent12345"
        files = {
            "file": ("malware_dropper.exe", io.BytesIO(sample_content), "application/x-dosexec")
        }
        data = {
            "llm_profile": "claude"
        }

        # 1. Submit sample for analysis
        post_resp = await client.post("/api/v1/analyses", files=files, data=data)
        assert post_resp.status_code == 201, post_resp.text
        ingested = post_resp.json()

        analysis_id = ingested["analysis_id"]
        assert ingested["status"] == "PENDING_TRIAGE"
        assert ingested["llm_profile"] == "claude"
        assert ingested["sample_name"] == "malware_dropper.exe"
        assert len(ingested["sample_sha256"]) == 64
        assert "root_artifact_id" in ingested

        # 2. Retrieve the analysis detail
        get_resp = await client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200
        detail = get_resp.json()

        assert detail["id"] == analysis_id
        assert detail["status"] in (AnalysisStatus.PENDING_TRIAGE.value, AnalysisStatus.TRIAGING.value, AnalysisStatus.READY_FOR_AGENTS.value)
        assert detail["verdict"] in (VerdictEnum.PENDING.value, VerdictEnum.BENIGN.value, VerdictEnum.SUSPICIOUS.value, VerdictEnum.MALICIOUS.value)
        assert detail["summary"]["total_artifacts"] >= 1
        assert len(detail["artifact_tree"]) >= 1

        root_node = detail["artifact_tree"][0]
        assert root_node["edge_type"] == "ROOT"
        assert root_node["artifact_index"] == 0
        assert root_node["sha256"] == ingested["sample_sha256"]
        assert root_node["size_bytes"] == len(sample_content)

        # 3. Retrieve listing
        list_resp = await client.get("/api/v1/analyses")
        assert list_resp.status_code == 200
        analyses_list = list_resp.json()
        assert len(analyses_list) >= 1
        assert analyses_list[0]["analysis_id"] == analysis_id


@pytest.mark.asyncio
async def test_get_nonexistent_analysis_returns_404(test_db_session):
    """Ensure querying a nonexistent UUID returns HTTP 404."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        fake_id = uuid.uuid4()
        response = await client.get(f"/api/v1/analyses/{fake_id}")
        assert response.status_code == 404


def test_build_artifact_tree_hierarchy():
    """Verify recursive artifact lineage tree builder."""
    analysis_id = uuid.uuid4()
    root_id = uuid.uuid4()
    macro_id = uuid.uuid4()
    pe_id = uuid.uuid4()
    now = datetime.now(timezone.utc)

    root_art = ArtifactModel(
        id=root_id,
        analysis_id=analysis_id,
        artifact_index=0,
        parent_artifact_id=None,
        edge_type="ROOT",
        sha256="1" * 64,
        md5="1" * 32,
        size_bytes=50000,
        storage_path="/path/root",
        metadata_json={},
        created_at=now,
    )
    macro_art = ArtifactModel(
        id=macro_id,
        analysis_id=analysis_id,
        artifact_index=1,
        parent_artifact_id=root_id,
        edge_type="CONTAINS_MACRO",
        sha256="2" * 64,
        md5="2" * 32,
        size_bytes=4000,
        storage_path="/path/macro",
        metadata_json={},
        created_at=now,
    )
    pe_art = ArtifactModel(
        id=pe_id,
        analysis_id=analysis_id,
        artifact_index=2,
        parent_artifact_id=macro_id,
        edge_type="EXTRACTED_PE",
        sha256="3" * 64,
        md5="3" * 32,
        size_bytes=35000,
        storage_path="/path/pe",
        metadata_json={},
        created_at=now,
    )

    tree = build_artifact_tree([root_art, macro_art, pe_art])
    assert len(tree) == 1
    assert tree[0].id == root_id
    assert len(tree[0].children) == 1
    assert tree[0].children[0].id == macro_id
    assert len(tree[0].children[0].children) == 1
    assert tree[0].children[0].children[0].id == pe_id
    assert tree[0].children[0].children[0].edge_type == ArtifactEdgeType.EXTRACTED_PE


@pytest.mark.asyncio
async def test_download_ghidra_gzf_endpoint(test_db_session, test_quarantine_dir):
    """Test GET /api/v1/analyses/{analysis_id}/artifacts/{artifact_id}/ghidra-gzf."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Ingest sample
        sample_content = b"MZ\x90\x00\x03\x00SampleMalwareBinaryContent12345"
        files = {"file": ("test_ghidra.exe", io.BytesIO(sample_content), "application/x-dosexec")}
        data = {"llm_profile": "local"}
        post_resp = await client.post("/api/v1/analyses", files=files, data=data)
        assert post_resp.status_code == 201
        ingested = post_resp.json()
        analysis_id = ingested["analysis_id"]
        root_artifact_id = ingested["root_artifact_id"]

        # 2. Query gzf before export exists -> 404
        gzf_resp = await client.get(f"/api/v1/analyses/{analysis_id}/artifacts/{root_artifact_id}/ghidra-gzf")
        assert gzf_resp.status_code == 404
        assert "not found" in gzf_resp.json()["detail"].lower()

        # 3. Create mock gzf file in exports dir
        exports_dir = test_quarantine_dir / "exports"
        exports_dir.mkdir(parents=True, exist_ok=True)
        fake_gzf = exports_dir / f"{analysis_id}_0.gzf"
        fake_gzf.write_bytes(b"GZF_MOCK_ARCHIVE_DATA")

        # 4. Query again -> 200 with content
        gzf_resp2 = await client.get(f"/api/v1/analyses/{analysis_id}/artifacts/{root_artifact_id}/ghidra-gzf")
        assert gzf_resp2.status_code == 200
        assert gzf_resp2.content == b"GZF_MOCK_ARCHIVE_DATA"
        assert "attachment" in gzf_resp2.headers.get("content-disposition", "") or "gzf" in gzf_resp2.headers.get("content-disposition", "")


@pytest.mark.asyncio
async def test_get_analysis_with_ghidra_annotations_serialization(test_db_session, test_quarantine_dir):
    """
    Validates GET /api/v1/analyses/{id} serialization when ghidra_annotations is populated,
    ensuring GhidraAnnotationRead correctly deserializes ORM records without schema mismatches.
    """
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Ingest a sample
        sample_content = b"MZ\x90\x00AnnotatedPEExecutableBinary12345"
        files = {"file": ("annotated.exe", io.BytesIO(sample_content), "application/x-dosexec")}
        data = {"llm_profile": "local"}
        post_resp = await client.post("/api/v1/analyses", files=files, data=data)
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]
        root_artifact_id = post_resp.json()["root_artifact_id"]

        # Insert a populated GhidraAnnotationModel directly into DB
        async with task_runner.session_maker() as session:
            annotation = GhidraAnnotationModel(
                analysis_id=uuid.UUID(analysis_id),
                artifact_id=uuid.UUID(root_artifact_id),
                annotation_type=GhidraAnnotationType.RENAME_FUNCTION.value,
                address="0x00401200",
                target_name="resolve_dynamic_apis",
                target_type="function",
                comment_text="Dynamically resolves VirtualAlloc and LoadLibraryA",
                status=AnnotationStatus.PROPOSED.value,
                metadata_json={"confidence": 0.95, "source": "GhidraWorker"},
            )
            session.add(annotation)
            await session.commit()

        # Retrieve analysis detail and verify serialization
        get_resp = await client.get(f"/api/v1/analyses/{analysis_id}")
        assert get_resp.status_code == 200, get_resp.text
        detail = get_resp.json()

        assert "ghidra_annotations" in detail
        assert len(detail["ghidra_annotations"]) == 1
        ann_out = detail["ghidra_annotations"][0]

        assert ann_out["annotation_type"] == "RENAME_FUNCTION"
        assert ann_out["address"] == "0x00401200"
        assert ann_out["target_name"] == "resolve_dynamic_apis"
        assert ann_out["target_type"] == "function"
        assert ann_out["comment_text"] == "Dynamically resolves VirtualAlloc and LoadLibraryA"
        assert ann_out["status"] == "PROPOSED"
        assert ann_out["metadata"] == {"confidence": 0.95, "source": "GhidraWorker"}
        assert detail["summary"]["total_annotations"] == 1


@pytest.mark.asyncio
async def test_delete_analysis_cleanup(test_db_session, test_quarantine_dir):
    """
    Validates DELETE /api/v1/analyses/{id}:
    - Deletes analysis record and cascaded Dual-Graph rows (artifacts, knowledge nodes, annotations, reports)
    - Deletes orphaned quarantined .bin files and exported .gzf files on disk
    - Preserves quarantined .bin files that are still referenced by other analyses
    - Returns 404 for non-existent analysis IDs
    """
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Ingest Sample 1
        sample_1_content = b"MZ\x90\x00Sample1BinaryExclusiveContent12345"
        files_1 = {"file": ("sample1.exe", io.BytesIO(sample_1_content), "application/x-dosexec")}
        data_1 = {"llm_profile": "local"}
        post_resp_1 = await client.post("/api/v1/analyses", files=files_1, data=data_1)
        assert post_resp_1.status_code == 201
        analysis_1_id = post_resp_1.json()["analysis_id"]
        artifact_1_id = post_resp_1.json()["root_artifact_id"]

        # 2. Ingest Sample 2 (shares identical binary with a child artifact)
        shared_content = b"MZ\x90\x00SharedChildPayloadContentABCDEF"
        files_2 = {"file": ("shared_sample.exe", io.BytesIO(shared_content), "application/x-dosexec")}
        data_2 = {"llm_profile": "local"}
        post_resp_2 = await client.post("/api/v1/analyses", files=files_2, data=data_2)
        assert post_resp_2.status_code == 201
        analysis_2_id = post_resp_2.json()["analysis_id"]
        shared_artifact_id = post_resp_2.json()["root_artifact_id"]

        # Fetch storage paths from DB
        async with task_runner.session_maker() as session:
            stmt_art1 = select(ArtifactModel).where(ArtifactModel.id == uuid.UUID(artifact_1_id))
            res_art1 = await session.execute(stmt_art1)
            art1 = res_art1.scalars().first()
            art1_storage_path = Path(art1.storage_path)

            stmt_art2 = select(ArtifactModel).where(ArtifactModel.id == uuid.UUID(shared_artifact_id))
            res_art2 = await session.execute(stmt_art2)
            art2 = res_art2.scalars().first()
            art2_storage_path = Path(art2.storage_path)

            assert art1_storage_path.exists(), "Exclusive .bin must exist before deletion"
            assert art2_storage_path.exists(), "Shared .bin must exist before deletion"

            # Attach the shared payload as a child artifact to Analysis 1 as well
            child_art = ArtifactModel(
                analysis_id=uuid.UUID(analysis_1_id),
                artifact_index=1,
                parent_artifact_id=uuid.UUID(artifact_1_id),
                edge_type=ArtifactEdgeType.UNPACKED_PAYLOAD.value,
                sha256=art2.sha256,
                md5=art2.md5,
                size_bytes=art2.size_bytes,
                mime_type=art2.mime_type,
                file_type=art2.file_type,
                storage_path=art2.storage_path,  # points to shared file
                metadata_json={},
                triage_metadata={},
            )
            session.add(child_art)

            # Add a knowledge node, annotation, and mock .gzf export for Analysis 1
            kn = KnowledgeNodeModel(
                analysis_id=uuid.UUID(analysis_1_id),
                node_type=KnowledgeNodeType.CAPABILITY.value,
                label="Injected Shellcode",
                properties={},
                evidence={"artifact_id": artifact_1_id, "snippet": "NOP sled"},
            )
            session.add(kn)

            ann = GhidraAnnotationModel(
                analysis_id=uuid.UUID(analysis_1_id),
                artifact_id=uuid.UUID(artifact_1_id),
                annotation_type=GhidraAnnotationType.PLATE_COMMENT.value,
                address="0x00401050",
                comment_text="Entrypoint hook",
                status=AnnotationStatus.APPLIED.value,
                metadata_json={},
            )
            session.add(ann)

            exports_dir = test_quarantine_dir / "exports"
            exports_dir.mkdir(parents=True, exist_ok=True)
            analysis_1_gzf = exports_dir / f"{analysis_1_id}_0.gzf"
            analysis_1_gzf.write_bytes(b"MOCK_ANALYSIS_1_GZF")

            report = ReportModel(
                analysis_id=uuid.UUID(analysis_1_id),
                verdict=VerdictEnum.SUSPICIOUS.value,
                confidence_score=0.85,
                summary="Suspicious dropper",
                executive_summary="Dropper payload detected",
                tactics_techniques=[],
                indicators_of_compromise=[],
                skeptic_critique={},
                artifact_graph_snapshot={},
                knowledge_graph_snapshot={},
                gzf_export_path=str(analysis_1_gzf),
            )
            session.add(report)
            await session.commit()

        # 3. Execute DELETE /api/v1/analyses/{analysis_1_id}
        del_resp = await client.delete(f"/api/v1/analyses/{analysis_1_id}")
        assert del_resp.status_code == 200
        del_json = del_resp.json()
        assert del_json["status"] == "deleted"
        assert del_json["analysis_id"] == analysis_1_id

        # 4. Verify DB cleanup: Analysis 1 records must no longer exist
        async with task_runner.session_maker() as session:
            assert (await session.execute(select(AnalysisModel).where(AnalysisModel.id == uuid.UUID(analysis_1_id)))).scalars().first() is None
            assert len((await session.execute(select(ArtifactModel).where(ArtifactModel.analysis_id == uuid.UUID(analysis_1_id)))).scalars().all()) == 0
            assert len((await session.execute(select(KnowledgeNodeModel).where(KnowledgeNodeModel.analysis_id == uuid.UUID(analysis_1_id)))).scalars().all()) == 0
            assert len((await session.execute(select(GhidraAnnotationModel).where(GhidraAnnotationModel.analysis_id == uuid.UUID(analysis_1_id)))).scalars().all()) == 0
            assert (await session.execute(select(ReportModel).where(ReportModel.analysis_id == uuid.UUID(analysis_1_id)))).scalars().first() is None

        # 5. Verify Disk cleanup
        assert not art1_storage_path.exists(), "Exclusive .bin file must be removed from disk"
        assert not analysis_1_gzf.exists(), "Exported .gzf file must be removed from disk"
        assert art2_storage_path.exists(), "Shared .bin file must STILL exist because Analysis 2 references it"

        # 6. Verify subsequent GET returns 404
        get_deleted_resp = await client.get(f"/api/v1/analyses/{analysis_1_id}")
        assert get_deleted_resp.status_code == 404

        # 7. Verify DELETE on non-existent UUID returns 404
        non_existent_uuid = str(uuid.uuid4())
        del_404_resp = await client.delete(f"/api/v1/analyses/{non_existent_uuid}")
        assert del_404_resp.status_code == 404


