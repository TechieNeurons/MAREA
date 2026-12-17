"""
Pydantic v2 Domain Models and API Schemas for MAREA Dual-Graph Architecture.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, computed_field


# ==============================================================================
# Enumerations
# ==============================================================================

class LLMProfile(str, Enum):
    LOCAL = "local"
    CLAUDE = "claude"
    GEMINI = "gemini"


class AnalysisStatus(str, Enum):
    PENDING_TRIAGE = "PENDING_TRIAGE"
    TRIAGING = "TRIAGING"
    READY_FOR_AGENTS = "READY_FOR_AGENTS"
    ANALYZING = "ANALYZING"
    VERIFYING = "VERIFYING"
    REPORTING = "REPORTING"
    DETECTION_ENGINEERING = "DETECTION_ENGINEERING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class VerdictEnum(str, Enum):
    PENDING = "PENDING"
    BENIGN = "BENIGN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    OBFUSCATED_INDETERMINATE = "OBFUSCATED_INDETERMINATE"


class ArtifactEdgeType(str, Enum):
    ROOT = "ROOT"
    CONTAINS_MACRO = "CONTAINS_MACRO"
    DECODED_BY_SCRIPT = "DECODED_BY_SCRIPT"
    EXTRACTED_PE = "EXTRACTED_PE"
    EXTRACTED_RESOURCE = "EXTRACTED_RESOURCE"
    SHELLCODE_CARVED = "SHELLCODE_CARVED"
    UNPACKED_PAYLOAD = "UNPACKED_PAYLOAD"
    EXTRACTED_FROM_ARCHIVE = "EXTRACTED_FROM_ARCHIVE"



class KnowledgeNodeType(str, Enum):
    EXECUTION_STEP = "ExecutionStep"
    FUNCTION = "Function"
    GLOBAL_VARIABLE = "GlobalVariable"
    CAPABILITY = "Capability"
    CRYPTO_ROUTINE = "CryptoRoutine"
    ANTI_ANALYSIS = "AntiAnalysis"
    C2 = "C2"
    COMMAND = "Command"
    IOC = "IOC"


class KnowledgeEdgeType(str, Enum):
    CALLS = "CALLS"
    RESOLVES_API = "RESOLVES_API"
    DECRYPTS = "DECRYPTS"
    DECODES = "DECODES"
    SPAWNS = "SPAWNS"
    EXECUTES_CMD = "EXECUTES_CMD"
    CONNECTS_TO = "CONNECTS_TO"
    PERSISTS_VIA = "PERSISTS_VIA"
    DELETES_SELF = "DELETES_SELF"
    QUERIES_ENV = "QUERIES_ENV"
    STORES_HANDLE = "STORES_HANDLE"
    IMPLEMENTS_TECHNIQUE = "IMPLEMENTS_TECHNIQUE"
    ASSOCIATED_WITH = "ASSOCIATED_WITH"
    DROPS = "DROPS"
    INJECTS_INTO = "INJECTS_INTO"
    PRECEDES = "PRECEDES"
    TRIGGERS = "TRIGGERS"


class AnalysisEventType(str, Enum):
    STATUS_CHANGE = "status_change"
    AGENT_STEP = "agent_step"
    AGENT_OUTPUT = "agent_output"
    AGENT_LOG = "agent_log"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    ERROR = "error"


class GhidraAnnotationType(str, Enum):
    RENAME_FUNCTION = "RENAME_FUNCTION"
    RENAME_GLOBAL = "RENAME_GLOBAL"
    RETYPE_POINTER = "RETYPE_POINTER"
    PLATE_COMMENT = "PLATE_COMMENT"
    EOL_COMMENT = "EOL_COMMENT"


class AnnotationStatus(str, Enum):
    PROPOSED = "PROPOSED"
    APPLIED = "APPLIED"
    FAILED = "FAILED"


# ==============================================================================
# Core Evidence Anchor (Enforces traceable provenance for all findings)
# ==============================================================================

class EvidenceAnchor(BaseModel):
    """
    Cryptographically and locationally binds any finding to a specific artifact,
    offset, and raw byte/decompiled snippet.
    """
    model_config = ConfigDict(extra="ignore")

    artifact_id: UUID = Field(
        ...,
        description="UUID of the artifact from which this evidence was extracted"
    )
    address_or_offset: str = Field(
        ...,
        description="Hexadecimal virtual address (e.g. 0x00401234) or file offset"
    )
    snippet: str = Field(
        ...,
        description="Decompiled C code, disassembly slice, or raw string/hex sequence"
    )
    description: Optional[str] = Field(
        default=None,
        description="Human-readable context or explanation of the finding"
    )


class TacticTechniqueItem(BaseModel):
    """
    Structured MITRE ATT&CK technique mapping with confidence rating and concrete static evidence anchor.
    Fully backward-compatible with legacy JSON records via sensible defaults.
    """
    model_config = ConfigDict(extra="ignore")

    tactic: str = Field(
        default="Execution",
        description="MITRE ATT&CK tactic (e.g. Execution, Defense Evasion, Persistence)"
    )
    technique_id: str = Field(
        default="T1059",
        description="MITRE ATT&CK technique or sub-technique ID (e.g. T1055.012, T1027.002, T1518.001)"
    )
    technique_name: str = Field(
        default="",
        description="Descriptive name of the MITRE ATT&CK technique"
    )
    description: str = Field(
        default="",
        description="Specific contextual description of the observed behavior"
    )
    confidence: str = Field(
        default="medium",
        description="Confidence level: 'high' | 'medium' | 'low'"
    )
    evidence_anchor: Optional[EvidenceAnchor] = Field(
        default=None,
        description="Optional static evidence anchor linking finding to artifact UUID, address/offset, and snippet"
    )


# ==============================================================================
# Artifact Graph Schemas
# ==============================================================================

class ArtifactBase(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    artifact_index: int = Field(default=0, ge=0)
    edge_type: ArtifactEdgeType = ArtifactEdgeType.ROOT
    sha256: str = Field(..., min_length=64, max_length=64)
    md5: str = Field(..., min_length=32, max_length=32)
    size_bytes: int = Field(..., ge=0)
    mime_type: Optional[str] = None
    file_type: Optional[str] = None
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("metadata", "metadata_json")
    )
    triage_metadata: Dict[str, Any] = Field(default_factory=dict)


class ArtifactCreate(ArtifactBase):
    analysis_id: UUID
    parent_artifact_id: Optional[UUID] = None
    storage_path: str


class ArtifactRead(ArtifactBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_id: UUID
    parent_artifact_id: Optional[UUID] = None
    storage_path: str
    created_at: datetime


ArtifactNodeRead = ArtifactRead


class ArtifactTreeNode(BaseModel):
    """Hierarchical node for visual artifact lineage inspection."""
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    artifact_index: int
    parent_artifact_id: Optional[UUID] = None
    edge_type: ArtifactEdgeType
    sha256: str
    size_bytes: int
    mime_type: Optional[str] = None
    file_type: Optional[str] = None
    triage_metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: Optional[datetime] = None
    children: List[ArtifactTreeNode] = Field(default_factory=list)


# ==============================================================================
# Knowledge Graph Schemas
# ==============================================================================

class KnowledgeNodeBase(BaseModel):
    node_type: KnowledgeNodeType
    label: str = Field(..., min_length=1, max_length=255)
    properties: Dict[str, Any] = Field(default_factory=dict)
    evidence: EvidenceAnchor


class KnowledgeNodeCreate(KnowledgeNodeBase):
    analysis_id: UUID


class KnowledgeNodeRead(KnowledgeNodeBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_id: UUID
    created_at: datetime


class KnowledgeEdgeBase(BaseModel):
    edge_type: KnowledgeEdgeType
    properties: Dict[str, Any] = Field(default_factory=dict)


class KnowledgeEdgeCreate(KnowledgeEdgeBase):
    analysis_id: UUID
    source_node_id: UUID
    target_node_id: UUID


class KnowledgeEdgeRead(KnowledgeEdgeBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_id: UUID
    source_node_id: UUID
    target_node_id: UUID
    created_at: datetime


# ==============================================================================
# Ghidra Annotation Schemas
# ==============================================================================

class GhidraAnnotationBase(BaseModel):
    annotation_type: GhidraAnnotationType
    address: str = Field(..., max_length=64)
    target_name: Optional[str] = Field(default=None, max_length=255)
    target_type: Optional[str] = Field(default=None, max_length=255)
    comment_text: Optional[str] = None
    status: AnnotationStatus = AnnotationStatus.PROPOSED
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GhidraAnnotationCreate(GhidraAnnotationBase):
    analysis_id: UUID
    artifact_id: UUID


class GhidraAnnotationRead(GhidraAnnotationBase):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_id: UUID
    artifact_id: UUID
    created_at: datetime


# ==============================================================================
# Events & Decompiled Functions Schemas
# ==============================================================================

class AnalysisEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_id: UUID
    seq: int
    event_type: str
    agent: str = ""
    message: str = ""
    payload: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class DecompiledFunctionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_id: UUID
    artifact_id: UUID
    address: str
    original_name: str
    ai_name: Optional[str] = None
    language: str = "c"
    source_code: str
    ai_summary: Optional[str] = None
    inline_notes: List[Dict[str, Any]] = Field(default_factory=list)
    importance_score: int = 0
    is_entry_or_main: bool = False
    created_at: datetime


# ==============================================================================
# Report Schemas
# ==============================================================================

class ReportRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_id: UUID
    verdict: VerdictEnum
    confidence_score: float
    summary: str
    executive_summary: str
    tactics_techniques: List[TacticTechniqueItem] = Field(default_factory=list)
    indicators_of_compromise: List[Dict[str, Any]] = Field(default_factory=list)
    detection_rules: Dict[str, Any] = Field(default_factory=dict)
    skeptic_critique: Dict[str, Any] = Field(default_factory=dict)
    artifact_graph_snapshot: Dict[str, Any] = Field(default_factory=dict)
    knowledge_graph_snapshot: Dict[str, Any] = Field(default_factory=dict)
    gzf_export_path: Optional[str] = None
    created_at: datetime

    @computed_field
    @property
    def mermaid_diagram(self) -> Optional[str]:
        if self.knowledge_graph_snapshot and isinstance(self.knowledge_graph_snapshot, dict):
            return self.knowledge_graph_snapshot.get("mermaid_diagram")
        return None


# ==============================================================================
# Analysis API Contracts
# ==============================================================================

class AnalysisCreateResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    analysis_id: UUID
    status: AnalysisStatus
    llm_profile: LLMProfile
    sample_name: str
    sample_sha256: str
    root_artifact_id: UUID
    created_at: datetime
    verdict: VerdictEnum = VerdictEnum.PENDING
    confidence_score: Optional[float] = None


class DualGraphSummary(BaseModel):
    total_artifacts: int = 0
    total_knowledge_nodes: int = 0
    total_knowledge_edges: int = 0
    total_annotations: int = 0


class AnalysisDetailResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    status: AnalysisStatus
    llm_profile: LLMProfile
    verdict: VerdictEnum
    confidence_score: Optional[float]
    sample_name: str
    sample_sha256: str
    created_at: datetime
    updated_at: datetime
    summary: DualGraphSummary
    artifact_tree: List[ArtifactTreeNode] = Field(default_factory=list)
    knowledge_nodes: List[KnowledgeNodeRead] = Field(default_factory=list)
    knowledge_edges: List[KnowledgeEdgeRead] = Field(default_factory=list)
    ghidra_annotations: List[GhidraAnnotationRead] = Field(default_factory=list)
    decompiled_functions: List[DecompiledFunctionRead] = Field(default_factory=list)
    report: Optional[ReportRead] = None


class HealthCheckResponse(BaseModel):
    status: str
    database_connected: bool
    quarantine_storage_ok: bool
    version: str = "1.0.0"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ArtifactTriageSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    artifact_index: int
    parent_artifact_id: Optional[UUID] = None
    edge_type: ArtifactEdgeType
    sha256: str
    md5: str
    size_bytes: int
    mime_type: Optional[str] = None
    file_type: Optional[str] = None
    storage_path: str
    triage_metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class AnalysisTriageResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    analysis_id: UUID
    status: AnalysisStatus
    verdict: VerdictEnum
    sample_name: str
    sample_sha256: str
    created_at: datetime
    updated_at: datetime
    total_artifacts: int
    artifacts: List[ArtifactTriageSummary] = Field(default_factory=list)
    knowledge_nodes: List[KnowledgeNodeRead] = Field(default_factory=list)
    knowledge_edges: List[KnowledgeEdgeRead] = Field(default_factory=list)
