"""
SQLAlchemy 2.0 Declarative ORM Models for MAREA Dual-Graph Architecture.
Supports native PostgreSQL 16 JSONB & UUID with cross-dialect compatibility.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

# Dialect-adaptive types (native JSONB and UUID on PostgreSQL 16, universal fallback elsewhere)
UUID_TYPE = Uuid(as_uuid=True).with_variant(PG_UUID(as_uuid=True), "postgresql")
JSON_TYPE = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class AnalysisModel(Base):
    __tablename__ = "analyses"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="PENDING_TRIAGE"
    )
    llm_profile: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="local"
    )
    verdict: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="PENDING"
    )
    confidence_score: Mapped[Optional[float]] = mapped_column(
        Numeric(5, 4),
        nullable=True
    )
    sample_name: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    sample_sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    artifacts: Mapped[List[ArtifactModel]] = relationship(
        "ArtifactModel",
        back_populates="analysis",
        cascade="all, delete-orphan",
        order_by="ArtifactModel.artifact_index"
    )
    knowledge_nodes: Mapped[List[KnowledgeNodeModel]] = relationship(
        "KnowledgeNodeModel",
        back_populates="analysis",
        cascade="all, delete-orphan"
    )
    knowledge_edges: Mapped[List[KnowledgeEdgeModel]] = relationship(
        "KnowledgeEdgeModel",
        back_populates="analysis",
        cascade="all, delete-orphan"
    )
    ghidra_annotations: Mapped[List[GhidraAnnotationModel]] = relationship(
        "GhidraAnnotationModel",
        back_populates="analysis",
        cascade="all, delete-orphan"
    )
    report: Mapped[Optional[ReportModel]] = relationship(
        "ReportModel",
        back_populates="analysis",
        uselist=False,
        cascade="all, delete-orphan"
    )
    events: Mapped[List[AnalysisEventModel]] = relationship(
        "AnalysisEventModel",
        back_populates="analysis",
        cascade="all, delete-orphan",
        order_by="AnalysisEventModel.seq"
    )
    decompiled_functions: Mapped[List[DecompiledFunctionModel]] = relationship(
        "DecompiledFunctionModel",
        back_populates="analysis",
        cascade="all, delete-orphan"
    )


class ArtifactModel(Base):
    __tablename__ = "artifacts"
    __table_args__ = (
        UniqueConstraint("analysis_id", "sha256", name="uq_analysis_artifact_sha"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("analyses.id", ondelete="CASCADE"),
        nullable=False
    )
    artifact_index: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0
    )
    parent_artifact_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID_TYPE,
        ForeignKey("artifacts.id", ondelete="SET NULL"),
        nullable=True
    )
    edge_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="ROOT"
    )
    sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )
    md5: Mapped[str] = mapped_column(
        String(32),
        nullable=False
    )
    size_bytes: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False
    )
    mime_type: Mapped[Optional[str]] = mapped_column(
        String(128),
        nullable=True
    )
    file_type: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    storage_path: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    metadata_json: Mapped[Dict[str, Any]] = mapped_column(
        "metadata",
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    triage_metadata: Mapped[Dict[str, Any]] = mapped_column(
        "triage_metadata",
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    analysis: Mapped[AnalysisModel] = relationship(
        "AnalysisModel",
        back_populates="artifacts"
    )
    parent_artifact: Mapped[Optional[ArtifactModel]] = relationship(
        "ArtifactModel",
        remote_side=[id],
        backref="child_artifacts"
    )
    ghidra_annotations: Mapped[List[GhidraAnnotationModel]] = relationship(
        "GhidraAnnotationModel",
        back_populates="artifact",
        cascade="all, delete-orphan"
    )
    decompiled_functions: Mapped[List[DecompiledFunctionModel]] = relationship(
        "DecompiledFunctionModel",
        back_populates="artifact",
        cascade="all, delete-orphan"
    )


class KnowledgeNodeModel(Base):
    __tablename__ = "knowledge_nodes"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("analyses.id", ondelete="CASCADE"),
        nullable=False
    )
    node_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )
    label: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    properties: Mapped[Dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    evidence: Mapped[Dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    analysis: Mapped[AnalysisModel] = relationship(
        "AnalysisModel",
        back_populates="knowledge_nodes"
    )
    out_edges: Mapped[List[KnowledgeEdgeModel]] = relationship(
        "KnowledgeEdgeModel",
        foreign_keys="KnowledgeEdgeModel.source_node_id",
        back_populates="source_node",
        cascade="all, delete-orphan"
    )
    in_edges: Mapped[List[KnowledgeEdgeModel]] = relationship(
        "KnowledgeEdgeModel",
        foreign_keys="KnowledgeEdgeModel.target_node_id",
        back_populates="target_node",
        cascade="all, delete-orphan"
    )


class KnowledgeEdgeModel(Base):
    __tablename__ = "knowledge_edges"
    __table_args__ = (
        UniqueConstraint("analysis_id", "source_node_id", "target_node_id", "edge_type", name="uq_knowledge_edge"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("analyses.id", ondelete="CASCADE"),
        nullable=False
    )
    source_node_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("knowledge_nodes.id", ondelete="CASCADE"),
        nullable=False
    )
    target_node_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("knowledge_nodes.id", ondelete="CASCADE"),
        nullable=False
    )
    edge_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )
    properties: Mapped[Dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    analysis: Mapped[AnalysisModel] = relationship(
        "AnalysisModel",
        back_populates="knowledge_edges"
    )
    source_node: Mapped[KnowledgeNodeModel] = relationship(
        "KnowledgeNodeModel",
        foreign_keys=[source_node_id],
        back_populates="out_edges"
    )
    target_node: Mapped[KnowledgeNodeModel] = relationship(
        "KnowledgeNodeModel",
        foreign_keys=[target_node_id],
        back_populates="in_edges"
    )


class GhidraAnnotationModel(Base):
    __tablename__ = "ghidra_annotations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("analyses.id", ondelete="CASCADE"),
        nullable=False
    )
    artifact_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("artifacts.id", ondelete="CASCADE"),
        nullable=False
    )
    annotation_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )
    address: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )
    target_name: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    target_type: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    comment_text: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="PROPOSED"
    )
    metadata_json: Mapped[Dict[str, Any]] = mapped_column(
        "metadata",
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    analysis: Mapped[AnalysisModel] = relationship(
        "AnalysisModel",
        back_populates="ghidra_annotations"
    )
    artifact: Mapped[ArtifactModel] = relationship(
        "ArtifactModel",
        back_populates="ghidra_annotations"
    )


class ReportModel(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("analyses.id", ondelete="CASCADE"),
        unique=True,
        nullable=False
    )
    verdict: Mapped[str] = mapped_column(
        String(32),
        nullable=False
    )
    confidence_score: Mapped[float] = mapped_column(
        Numeric(5, 4),
        nullable=False
    )
    summary: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    executive_summary: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    tactics_techniques: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=list
    )
    indicators_of_compromise: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=list
    )
    detection_rules: Mapped[Dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    skeptic_critique: Mapped[Dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    artifact_graph_snapshot: Mapped[Dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    knowledge_graph_snapshot: Mapped[Dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    gzf_export_path: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    analysis: Mapped[AnalysisModel] = relationship(
        "AnalysisModel",
        back_populates="report"
    )


class AnalysisEventModel(Base):
    __tablename__ = "analysis_events"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("analyses.id", ondelete="CASCADE"),
        nullable=False
    )
    seq: Mapped[int] = mapped_column(
        Integer,
        nullable=False
    )
    event_type: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )
    agent: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default=""
    )
    message: Mapped[str] = mapped_column(
        Text,
        nullable=False,
        default=""
    )
    payload: Mapped[Dict[str, Any]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    analysis: Mapped[AnalysisModel] = relationship(
        "AnalysisModel",
        back_populates="events"
    )


class DecompiledFunctionModel(Base):
    __tablename__ = "decompiled_functions"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        primary_key=True,
        default=uuid.uuid4
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("analyses.id", ondelete="CASCADE"),
        nullable=False
    )
    artifact_id: Mapped[uuid.UUID] = mapped_column(
        UUID_TYPE,
        ForeignKey("artifacts.id", ondelete="CASCADE"),
        nullable=False
    )
    address: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )
    original_name: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    ai_name: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    language: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="c"
    )
    source_code: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    ai_summary: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    inline_notes: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSON_TYPE,
        nullable=False,
        default=list
    )
    importance_score: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0
    )
    is_entry_or_main: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc)
    )

    # Relationships
    analysis: Mapped[AnalysisModel] = relationship(
        "AnalysisModel",
        back_populates="decompiled_functions"
    )
    artifact: Mapped[ArtifactModel] = relationship(
        "ArtifactModel",
        back_populates="decompiled_functions"
    )


# Convenient domain aliases for backwards compatibility and clean imports
Analysis = AnalysisModel
Artifact = ArtifactModel
KnowledgeNode = KnowledgeNodeModel
KnowledgeEdge = KnowledgeEdgeModel
GhidraAnnotation = GhidraAnnotationModel
Report = ReportModel
AnalysisEvent = AnalysisEventModel
DecompiledFunction = DecompiledFunctionModel


