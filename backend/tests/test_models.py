"""
Unit tests for MAREA Pydantic v2 domain schemas and Dual-Graph models.
"""

import uuid
from datetime import datetime, timezone
import pytest
from pydantic import ValidationError

from app.db.models import (
    AnalysisCreateResponse,
    AnalysisDetailResponse,
    AnalysisStatus,
    AnnotationStatus,
    ArtifactEdgeType,
    ArtifactRead,
    ArtifactTreeNode,
    DualGraphSummary,
    EvidenceAnchor,
    GhidraAnnotationType,
    KnowledgeEdgeRead,
    KnowledgeEdgeType,
    KnowledgeNodeRead,
    KnowledgeNodeType,
    LLMProfile,
    VerdictEnum,
)


def test_evidence_anchor_valid():
    """Test valid EvidenceAnchor instantiation and serialization."""
    art_id = uuid.uuid4()
    anchor = EvidenceAnchor(
        artifact_id=art_id,
        address_or_offset="0x00401050",
        snippet="mov eax, [ebp-4]\ncall sub_402000",
        description="Key decryption loop entry point",
    )
    assert anchor.artifact_id == art_id
    assert anchor.address_or_offset == "0x00401050"
    assert "sub_402000" in anchor.snippet
    assert anchor.description == "Key decryption loop entry point"


def test_evidence_anchor_missing_required_fields():
    """Test that EvidenceAnchor fails when required fields are missing."""
    with pytest.raises(ValidationError):
        # Missing snippet and address_or_offset
        EvidenceAnchor(artifact_id=uuid.uuid4())  # type: ignore


def test_knowledge_node_schema():
    """Test KnowledgeNode schema with embedded EvidenceAnchor."""
    art_id = uuid.uuid4()
    node_id = uuid.uuid4()
    analysis_id = uuid.uuid4()

    evidence = EvidenceAnchor(
        artifact_id=art_id,
        address_or_offset="0x140001000",
        snippet="char* key = RC4_KSA(buffer);",
        description="RC4 key schedule initialization",
    )

    kn = KnowledgeNodeRead(
        id=node_id,
        analysis_id=analysis_id,
        node_type=KnowledgeNodeType.CRYPTO_ROUTINE,
        label="RC4_KSA",
        properties={"algorithm": "RC4", "key_size_bits": 128},
        evidence=evidence,
        created_at=datetime.now(timezone.utc),
    )

    assert kn.node_type == KnowledgeNodeType.CRYPTO_ROUTINE
    assert kn.label == "RC4_KSA"
    assert kn.evidence.address_or_offset == "0x140001000"
    assert kn.properties["algorithm"] == "RC4"


def test_knowledge_edge_schema():
    """Test KnowledgeEdge schema instantiation."""
    edge = KnowledgeEdgeRead(
        id=uuid.uuid4(),
        analysis_id=uuid.uuid4(),
        source_node_id=uuid.uuid4(),
        target_node_id=uuid.uuid4(),
        edge_type=KnowledgeEdgeType.DECRYPTS,
        properties={"method": "xor_rolling"},
        created_at=datetime.now(timezone.utc),
    )
    assert edge.edge_type == KnowledgeEdgeType.DECRYPTS
    assert edge.properties["method"] == "xor_rolling"


def test_artifact_tree_structure():
    """Test ArtifactTreeNode hierarchical nesting."""
    root_id = uuid.uuid4()
    child_id = uuid.uuid4()
    now = datetime.now(timezone.utc)

    child_node = ArtifactTreeNode(
        id=child_id,
        artifact_index=1,
        parent_artifact_id=root_id,
        edge_type=ArtifactEdgeType.DECODED_BY_SCRIPT,
        sha256="b" * 64,
        size_bytes=2048,
        mime_type="application/x-dosexec",
        file_type="PE32 Executable",
        created_at=now,
        children=[],
    )

    root_node = ArtifactTreeNode(
        id=root_id,
        artifact_index=0,
        parent_artifact_id=None,
        edge_type=ArtifactEdgeType.ROOT,
        sha256="a" * 64,
        size_bytes=10240,
        mime_type="application/zip",
        file_type="ZIP Archive",
        created_at=now,
        children=[child_node],
    )

    assert len(root_node.children) == 1
    assert root_node.children[0].id == child_id
    assert root_node.children[0].edge_type == ArtifactEdgeType.DECODED_BY_SCRIPT


def test_analysis_detail_response_serialization():
    """Test full serialization of AnalysisDetailResponse."""
    analysis_id = uuid.uuid4()
    now = datetime.now(timezone.utc)

    detail = AnalysisDetailResponse(
        id=analysis_id,
        status=AnalysisStatus.ANALYZING,
        llm_profile=LLMProfile.CLAUDE,
        verdict=VerdictEnum.SUSPICIOUS,
        confidence_score=0.85,
        sample_name="trojan_dropper.exe",
        sample_sha256="c" * 64,
        created_at=now,
        updated_at=now,
        summary=DualGraphSummary(
            total_artifacts=1,
            total_knowledge_nodes=0,
            total_knowledge_edges=0,
            total_annotations=0,
        ),
        artifact_tree=[],
        knowledge_nodes=[],
        knowledge_edges=[],
        report=None,
    )

    assert detail.status == AnalysisStatus.ANALYZING
    assert detail.llm_profile == LLMProfile.CLAUDE
    assert detail.verdict == VerdictEnum.SUSPICIOUS
    assert detail.confidence_score == 0.85
    assert detail.summary.total_artifacts == 1


def test_ready_for_agents_and_triage_models():
    """Test READY_FOR_AGENTS status and AnalysisTriageResponse model."""
    assert AnalysisStatus.READY_FOR_AGENTS.value == "READY_FOR_AGENTS"

    from app.db.models import AnalysisTriageResponse, ArtifactTriageSummary

    art_id = uuid.uuid4()
    analysis_id = uuid.uuid4()
    now = datetime.now(timezone.utc)

    art_summary = ArtifactTriageSummary(
        id=art_id,
        artifact_index=0,
        parent_artifact_id=None,
        edge_type=ArtifactEdgeType.ROOT,
        sha256="d" * 64,
        md5="e" * 32,
        size_bytes=512,
        mime_type="application/x-dosexec",
        file_type="PE32 Executable",
        storage_path="/app/quarantine/sample.bin",
        triage_metadata={"format": "PE", "overall_entropy": 6.5},
        created_at=now,
    )

    triage_resp = AnalysisTriageResponse(
        analysis_id=analysis_id,
        status=AnalysisStatus.READY_FOR_AGENTS,
        verdict=VerdictEnum.SUSPICIOUS,
        sample_name="sample.exe",
        sample_sha256="d" * 64,
        created_at=now,
        updated_at=now,
        total_artifacts=1,
        artifacts=[art_summary],
        knowledge_nodes=[],
        knowledge_edges=[],
    )

    assert triage_resp.status == AnalysisStatus.READY_FOR_AGENTS
    assert triage_resp.artifacts[0].triage_metadata["format"] == "PE"
