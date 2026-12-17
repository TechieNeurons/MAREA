"""
FastAPI Routes for MAREA Ingestion, Dual-Graph Exploration, and Health.
"""

from __future__ import annotations

import logging
import asyncio
from pathlib import Path
from typing import Dict, List, Optional
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import FileResponse, Response, StreamingResponse
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import settings
from app.db.database import check_db_connection, get_db
from app.db.models import (
    AnalysisCreateResponse,
    AnalysisDetailResponse,
    AnalysisEventRead,
    AnalysisStatus,
    AnalysisTriageResponse,
    AnnotationStatus,
    ArtifactTriageSummary,
    ArtifactTreeNode,
    DecompiledFunctionRead,
    DualGraphSummary,
    EvidenceAnchor,
    GhidraAnnotationRead,
    HealthCheckResponse,
    KnowledgeEdgeRead,
    KnowledgeNodeRead,
    LLMProfile,
    ReportRead,
    VerdictEnum,
)
from app.db.orm import (
    AnalysisEventModel,
    AnalysisModel,
    ArtifactModel,
    DecompiledFunctionModel,
    GhidraAnnotationModel,
    KnowledgeEdgeModel,
    KnowledgeNodeModel,
    ReportModel,
)
from app.services.quarantine import quarantine_service
from app.services.task_runner import task_runner
from app.agents.sse import sse_manager

logger = logging.getLogger("marea.api")

router = APIRouter()


# ==============================================================================
# 1. System Health Endpoint
# ==============================================================================

@router.get(
    "/health",
    response_model=HealthCheckResponse,
    tags=["System"],
    summary="Probe system database and quarantine storage health",
)
async def health_check():
    """
    Validates end-to-end operational readiness:
    - PostgreSQL 16 connectivity (executes probe SELECT 1)
    - Quarantine directory permissions and writeability
    """
    db_ok = await check_db_connection()
    quarantine_ok = quarantine_service.check_health()

    is_healthy = db_ok and quarantine_ok
    status_str = "healthy" if is_healthy else "degraded"

    return HealthCheckResponse(
        status=status_str,
        database_connected=db_ok,
        quarantine_storage_ok=quarantine_ok,
        version="1.0.0",
    )


# ==============================================================================
# 2. Analysis Ingestion Pipeline
# ==============================================================================

@router.post(
    "/api/v1/analyses",
    response_model=AnalysisCreateResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Analyses"],
    summary="Ingest suspicious sample into quarantine and initialize Dual-Graph analysis",
)
async def create_analysis(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(..., description="Malware sample or payload to be analyzed"),
    archive_password: Optional[str] = Form(
        default=None,
        description="Password for password-protected ZIP archive",
    ),
    llm_profile: LLMProfile = Form(
        default=LLMProfile.LOCAL,
        description="LLM routing profile (local, claude, gemini)",
    ),
    db: AsyncSession = Depends(get_db),
):
    """
    Secure Ingestion Endpoint:
    1. Streams binary in 64KB chunks directly into isolated quarantine storage.
    2. Concurrently computes cryptographic hashes (SHA-256 and MD5).
    3. Renames the binary to its content-addressable SHA-256 hash.
    4. Creates the master Analysis tracking record in PostgreSQL (`PENDING_TRIAGE`).
    5. Creates root Artifact #0 in the Artifact Graph.
    6. Automatically schedules deterministic background triage.
    7. Returns analysis tracking metadata.
    """
    logger.info(f"Received sample submission: filename='{file.filename}', profile='{llm_profile}'")

    # 1. Stream sample to quarantine storage
    quarantine_res = await quarantine_service.stream_and_quarantine(file)

    try:
        # 2. Check if an active analysis with this exact sample already exists
        stmt_existing = select(AnalysisModel).where(
            AnalysisModel.sample_sha256 == quarantine_res.sha256
        ).order_by(desc(AnalysisModel.created_at))
        result_existing = await db.execute(stmt_existing)
        existing_analysis = result_existing.scalars().first()

        # Create new analysis instance
        analysis = AnalysisModel(
            status=AnalysisStatus.PENDING_TRIAGE.value,
            llm_profile=llm_profile.value,
            verdict=VerdictEnum.PENDING.value,
            sample_name=quarantine_res.original_filename,
            sample_sha256=quarantine_res.sha256,
        )
        db.add(analysis)
        await db.flush()  # Generates analysis.id

        root_metadata = dict(quarantine_res.metadata)
        if archive_password:
            root_metadata["archive_password"] = archive_password

        # 3. Create Root Artifact #0 Node
        root_artifact = ArtifactModel(
            analysis_id=analysis.id,
            artifact_index=0,
            parent_artifact_id=None,
            edge_type="ROOT",
            sha256=quarantine_res.sha256,
            md5=quarantine_res.md5,
            size_bytes=quarantine_res.size_bytes,
            mime_type=quarantine_res.mime_type,
            file_type=quarantine_res.file_type,
            storage_path=quarantine_res.storage_path,
            metadata_json=root_metadata,
            triage_metadata={},
        )
        db.add(root_artifact)
        await db.flush()  # Generates root_artifact.id

        await db.commit()
        await db.refresh(analysis)

        # 4. Trigger deterministic static triage pipeline in background
        background_tasks.add_task(task_runner.run_triage_task, analysis.id)

        logger.info(
            f"Successfully ingested analysis={analysis.id}, root_artifact={root_artifact.id}, "
            f"sha256={quarantine_res.sha256}. Queued deterministic triage."
        )

        return AnalysisCreateResponse(
            analysis_id=analysis.id,
            status=AnalysisStatus(analysis.status),
            llm_profile=LLMProfile(analysis.llm_profile),
            sample_name=analysis.sample_name,
            sample_sha256=analysis.sample_sha256,
            root_artifact_id=root_artifact.id,
            created_at=analysis.created_at,
        )

    except Exception as exc:
        await db.rollback()
        logger.error(f"Failed to record analysis in database: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to persist analysis in database: {str(exc)}",
        )


# ==============================================================================
# 3. Query Analysis & Dual-Graph State
# ==============================================================================

def build_artifact_tree(artifacts: List[ArtifactModel]) -> List[ArtifactTreeNode]:
    """
    Constructs a tree representation of artifact lineage from flat DB records.
    """
    node_map: Dict[UUID, ArtifactTreeNode] = {}
    for art in artifacts:
        node_map[art.id] = ArtifactTreeNode(
            id=art.id,
            artifact_index=art.artifact_index,
            parent_artifact_id=art.parent_artifact_id,
            edge_type=art.edge_type,
            sha256=art.sha256,
            size_bytes=art.size_bytes,
            mime_type=art.mime_type,
            file_type=art.file_type,
            triage_metadata=art.triage_metadata or {},
            created_at=art.created_at,
            children=[],
        )

    root_nodes: List[ArtifactTreeNode] = []
    for art in artifacts:
        current_node = node_map[art.id]
        if art.parent_artifact_id and art.parent_artifact_id in node_map:
            node_map[art.parent_artifact_id].children.append(current_node)
        else:
            root_nodes.append(current_node)

    return root_nodes


@router.get(
    "/api/v1/analyses/{analysis_id}",
    response_model=AnalysisDetailResponse,
    tags=["Analyses"],
    summary="Get comprehensive analysis status and Dual-Graph state",
)
async def get_analysis(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """
    Retrieves the complete state of an analysis session:
    - High-level verdict, confidence, and lifecycle status.
    - Full Artifact Graph lineage tree (root sample down to decoded children).
    - Knowledge Graph nodes with unforgeable evidence anchors.
    - Knowledge Graph typed relationships (calls, decrypts, etc.).
    - Synthesis report (if completed).
    """
    stmt = (
        select(AnalysisModel)
        .where(AnalysisModel.id == analysis_id)
        .options(
            selectinload(AnalysisModel.artifacts),
            selectinload(AnalysisModel.knowledge_nodes),
            selectinload(AnalysisModel.knowledge_edges),
            selectinload(AnalysisModel.ghidra_annotations),
            selectinload(AnalysisModel.decompiled_functions),
            selectinload(AnalysisModel.report),
        )
    )
    result = await db.execute(stmt)
    analysis = result.scalars().first()

    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis with ID '{analysis_id}' was not found.",
        )

    # Build artifact hierarchy tree
    artifact_tree = build_artifact_tree(analysis.artifacts)

    # Format knowledge nodes ensuring evidence anchor conforms to schema
    knowledge_nodes_out: List[KnowledgeNodeRead] = []
    for kn in analysis.knowledge_nodes:
        ev_data = kn.evidence or {}
        evidence_anchor = EvidenceAnchor(
            artifact_id=ev_data.get("artifact_id", analysis.artifacts[0].id if analysis.artifacts else analysis.id),
            address_or_offset=str(ev_data.get("address_or_offset", "0x0")),
            snippet=str(ev_data.get("snippet", "")),
            description=ev_data.get("description"),
        )
        knowledge_nodes_out.append(
            KnowledgeNodeRead(
                id=kn.id,
                analysis_id=kn.analysis_id,
                node_type=kn.node_type,
                label=kn.label,
                properties=kn.properties,
                evidence=evidence_anchor,
                created_at=kn.created_at,
            )
        )

    # Format knowledge edges
    knowledge_edges_out = [
        KnowledgeEdgeRead(
            id=ke.id,
            analysis_id=ke.analysis_id,
            source_node_id=ke.source_node_id,
            target_node_id=ke.target_node_id,
            edge_type=ke.edge_type,
            properties=ke.properties,
            created_at=ke.created_at,
        )
        for ke in analysis.knowledge_edges
    ]

    # Format annotations
    annotations_out = [
        GhidraAnnotationRead(
            id=ann.id,
            analysis_id=ann.analysis_id,
            artifact_id=ann.artifact_id,
            annotation_type=ann.annotation_type,
            address=ann.address,
            target_name=ann.target_name,
            target_type=ann.target_type,
            comment_text=ann.comment_text,
            status=AnnotationStatus(ann.status),
            metadata=ann.metadata_json or {},
            created_at=ann.created_at,
        )
        for ann in analysis.ghidra_annotations
    ]

    # Format decompiled functions
    decompiled_functions_out = [
        DecompiledFunctionRead.model_validate(fn)
        for fn in sorted(analysis.decompiled_functions, key=lambda f: f.importance_score, reverse=True)
    ]

    # Summary metrics
    summary = DualGraphSummary(
        total_artifacts=len(analysis.artifacts),
        total_knowledge_nodes=len(analysis.knowledge_nodes),
        total_knowledge_edges=len(analysis.knowledge_edges),
        total_annotations=len(analysis.ghidra_annotations),
    )

    # Report if present
    report_out: Optional[ReportRead] = None
    if analysis.report:
        report_out = ReportRead.model_validate(analysis.report)

    return AnalysisDetailResponse(
        id=analysis.id,
        status=AnalysisStatus(analysis.status),
        llm_profile=LLMProfile(analysis.llm_profile),
        verdict=VerdictEnum(analysis.verdict),
        confidence_score=float(analysis.confidence_score) if analysis.confidence_score is not None else None,
        sample_name=analysis.sample_name,
        sample_sha256=analysis.sample_sha256,
        created_at=analysis.created_at,
        updated_at=analysis.updated_at,
        summary=summary,
        artifact_tree=artifact_tree,
        knowledge_nodes=knowledge_nodes_out,
        knowledge_edges=knowledge_edges_out,
        ghidra_annotations=annotations_out,
        decompiled_functions=decompiled_functions_out,
        report=report_out,
    )


@router.delete(
    "/api/v1/analyses/{analysis_id}",
    tags=["Analyses"],
    summary="Delete an analysis and clean up all associated records and storage files",
    status_code=status.HTTP_200_OK,
)
async def delete_analysis(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """
    Deletes the analysis tracking record, cascaded Dual-Graph entities
    (artifacts, knowledge nodes, knowledge edges, annotations, reports),
    and removes any orphaned quarantine .bin and exported .gzf files from disk.
    """
    stmt = (
        select(AnalysisModel)
        .where(AnalysisModel.id == analysis_id)
        .options(
            selectinload(AnalysisModel.artifacts),
            selectinload(AnalysisModel.report),
        )
    )
    res = await db.execute(stmt)
    analysis = res.scalars().first()

    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis with ID '{analysis_id}' was not found.",
        )

    # Collect storage paths of quarantined .bin files and gzf files before deletion
    artifact_storage_paths = [
        art.storage_path for art in analysis.artifacts if art.storage_path
    ]
    report_gzf_path = analysis.report.gzf_export_path if analysis.report else None

    # Delete the analysis from DB (cascades to artifacts, knowledge_nodes, knowledge_edges, ghidra_annotations, reports)
    await db.delete(analysis)
    await db.commit()

    # Clean up exported .gzf files on disk
    exports_dir = quarantine_service.storage_dir / "exports"
    if exports_dir.exists():
        for f in exports_dir.glob(f"{analysis_id}_*.gzf"):
            try:
                f.unlink(missing_ok=True)
                logger.info(f"Removed .gzf export file: {f}")
            except Exception as e:
                logger.warning(f"Failed to remove .gzf file {f}: {e}")

    if report_gzf_path:
        stmt_gzf = select(ReportModel).where(ReportModel.gzf_export_path == report_gzf_path)
        res_gzf = await db.execute(stmt_gzf)
        if not res_gzf.scalars().first():
            try:
                Path(report_gzf_path).unlink(missing_ok=True)
            except Exception as e:
                logger.warning(f"Failed to remove report gzf file {report_gzf_path}: {e}")

    # Clean up quarantined .bin files if not referenced by any other analysis
    for path_str in set(artifact_storage_paths):
        stmt_ref = select(ArtifactModel).where(ArtifactModel.storage_path == path_str)
        res_ref = await db.execute(stmt_ref)
        still_referenced = res_ref.scalars().first()
        if not still_referenced:
            try:
                p = Path(path_str)
                if p.exists():
                    p.unlink(missing_ok=True)
                    logger.info(f"Removed unreferenced quarantine file: {path_str}")
            except Exception as e:
                logger.warning(f"Failed to remove quarantine file {path_str}: {e}")

    return {
        "status": "deleted",
        "analysis_id": str(analysis_id),
        "message": f"Analysis '{analysis_id}' and all associated records deleted successfully.",
    }


@router.get(
    "/api/v1/analyses/{analysis_id}/triage",
    response_model=AnalysisTriageResponse,
    tags=["Analyses"],
    summary="Get full deterministic triage report across all artifacts in the analysis",
)
async def get_analysis_triage(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """
    Returns full deterministic static analysis results for all artifacts in the analysis session:
    - Current analysis lifecycle status and verdict.
    - Full list of artifacts with their format, entropy, YARA matches, and child payload extractions.
    - Grounded Knowledge Graph nodes with exact EvidenceAnchors.
    """
    stmt = (
        select(AnalysisModel)
        .where(AnalysisModel.id == analysis_id)
        .options(
            selectinload(AnalysisModel.artifacts),
            selectinload(AnalysisModel.knowledge_nodes),
            selectinload(AnalysisModel.knowledge_edges),
        )
    )
    result = await db.execute(stmt)
    analysis = result.scalars().first()

    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis with ID '{analysis_id}' was not found.",
        )

    artifacts_out: List[ArtifactTriageSummary] = []
    for art in sorted(analysis.artifacts, key=lambda a: a.artifact_index):
        artifacts_out.append(
            ArtifactTriageSummary(
                id=art.id,
                artifact_index=art.artifact_index,
                parent_artifact_id=art.parent_artifact_id,
                edge_type=art.edge_type,
                sha256=art.sha256,
                md5=art.md5,
                size_bytes=art.size_bytes,
                mime_type=art.mime_type,
                file_type=art.file_type,
                storage_path=art.storage_path,
                triage_metadata=art.triage_metadata or {},
                created_at=art.created_at,
            )
        )

    knowledge_nodes_out: List[KnowledgeNodeRead] = []
    for kn in analysis.knowledge_nodes:
        ev_data = kn.evidence or {}
        evidence_anchor = EvidenceAnchor(
            artifact_id=ev_data.get("artifact_id", analysis.artifacts[0].id if analysis.artifacts else analysis.id),
            address_or_offset=str(ev_data.get("address_or_offset", "0x0")),
            snippet=str(ev_data.get("snippet", "")),
            description=ev_data.get("description"),
        )
        knowledge_nodes_out.append(
            KnowledgeNodeRead(
                id=kn.id,
                analysis_id=kn.analysis_id,
                node_type=kn.node_type,
                label=kn.label,
                properties=kn.properties,
                evidence=evidence_anchor,
                created_at=kn.created_at,
            )
        )

    knowledge_edges_out: List[KnowledgeEdgeRead] = [
        KnowledgeEdgeRead(
            id=ke.id,
            analysis_id=ke.analysis_id,
            source_node_id=ke.source_node_id,
            target_node_id=ke.target_node_id,
            edge_type=ke.edge_type,
            properties=ke.properties,
            created_at=ke.created_at,
        )
        for ke in analysis.knowledge_edges
    ]

    return AnalysisTriageResponse(
        analysis_id=analysis.id,
        status=AnalysisStatus(analysis.status),
        verdict=VerdictEnum(analysis.verdict),
        sample_name=analysis.sample_name,
        sample_sha256=analysis.sample_sha256,
        created_at=analysis.created_at,
        updated_at=analysis.updated_at,
        total_artifacts=len(artifacts_out),
        artifacts=artifacts_out,
        knowledge_nodes=knowledge_nodes_out,
        knowledge_edges=knowledge_edges_out,
    )


# ==============================================================================
# 4. List Analyses Endpoint
# ==============================================================================

@router.get(
    "/api/v1/analyses",
    response_model=List[AnalysisCreateResponse],
    tags=["Analyses"],
    summary="List recent malware analysis sessions",
)
async def list_analyses(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
):
    """
    Returns a paginated list of recent analyses.
    """
    stmt = (
        select(AnalysisModel)
        .options(
            selectinload(AnalysisModel.artifacts),
            selectinload(AnalysisModel.report),
        )
        .order_by(desc(AnalysisModel.created_at))
        .offset(offset)
        .limit(limit)
    )
    result = await db.execute(stmt)
    analyses = result.scalars().all()

    items = []
    for a in analyses:
        root_art_id = a.artifacts[0].id if a.artifacts else a.id
        verdict_val = a.verdict
        conf_score = float(a.confidence_score) if a.confidence_score is not None else None
        if (verdict_val == "PENDING" or not verdict_val) and a.report and a.report.verdict:
            verdict_val = a.report.verdict
            if conf_score is None and a.report.confidence_score is not None:
                conf_score = float(a.report.confidence_score)

        items.append(
            AnalysisCreateResponse(
                analysis_id=a.id,
                status=AnalysisStatus(a.status),
                llm_profile=LLMProfile(a.llm_profile),
                sample_name=a.sample_name,
                sample_sha256=a.sample_sha256,
                root_artifact_id=root_art_id,
                created_at=a.created_at,
                verdict=VerdictEnum(verdict_val) if verdict_val else VerdictEnum.PENDING,
                confidence_score=conf_score,
            )
        )
    return items


# ==============================================================================
# 5. Ghidra GZF Export Endpoint
# ==============================================================================

@router.get(
    "/api/v1/analyses/{analysis_id}/artifacts/{artifact_id}/ghidra-gzf",
    tags=["Analyses"],
    summary="Download Ghidra .gzf export for an artifact",
)
async def download_ghidra_gzf(
    analysis_id: UUID,
    artifact_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """
    Returns the portable .gzf archive for the artifact if it has been exported.
    """
    stmt = select(ArtifactModel).where(
        ArtifactModel.id == artifact_id, 
        ArtifactModel.analysis_id == analysis_id
    )
    result = await db.execute(stmt)
    artifact = result.scalars().first()
    
    if not artifact:
        # If artifact_id doesn't match directly, check if it's the analysis_id itself or root
        stmt_any = select(ArtifactModel).where(ArtifactModel.analysis_id == analysis_id)
        res_any = await db.execute(stmt_any)
        all_artifacts = res_any.scalars().all()
        artifact = all_artifacts[0] if all_artifacts else None

    if not artifact:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Artifact not found in this analysis"
        )
        
    exports_dir = quarantine_service.storage_dir / "exports"
    candidate_paths: List[Path] = []

    # 1. Check explicit gzf_export_path recorded in artifact metadata
    if artifact.metadata and isinstance(artifact.metadata, dict) and artifact.metadata.get("gzf_export_path"):
        candidate_paths.append(Path(artifact.metadata["gzf_export_path"]))

    # 2. Check report gzf_export_path
    stmt_rep = select(ReportModel).where(ReportModel.analysis_id == analysis_id)
    rep_res = await db.execute(stmt_rep)
    report = rep_res.scalars().first()
    if report and report.gzf_export_path:
        candidate_paths.append(Path(report.gzf_export_path))

    # 3. Check standard export naming by artifact_index
    candidate_paths.append(exports_dir / f"{analysis_id}_{artifact.artifact_index}.gzf")

    # 4. Check any gzf files for this analysis in exports_dir
    if exports_dir.exists():
        for p in exports_dir.glob(f"{analysis_id}_*.gzf"):
            candidate_paths.append(p)

    gzf_path: Optional[Path] = None
    for p in candidate_paths:
        if p and p.exists() and p.is_file():
            gzf_path = p
            break

    if not gzf_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Ghidra .gzf export not found for this artifact. Ensure 'annotate-and-export' was called."
        )
        
    return FileResponse(
        path=gzf_path,
        media_type="application/octet-stream",
        filename=f"{artifact.sha256[:8]}_{artifact.artifact_index}.gzf"
    )


# ==============================================================================
# 5b. Events & Decompiled Functions Endpoints
# ==============================================================================

@router.get(
    "/api/v1/analyses/{analysis_id}/events",
    response_model=List[AnalysisEventRead],
    tags=["Analyses"],
    summary="List chronological agent events and audit history",
)
async def list_analysis_events(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """
    Returns the persistent sequential audit trail of all agent steps, tool calls,
    outputs, and status changes for an analysis session.
    """
    stmt = (
        select(AnalysisEventModel)
        .where(AnalysisEventModel.analysis_id == analysis_id)
        .order_by(AnalysisEventModel.seq.asc())
    )
    result = await db.execute(stmt)
    events = result.scalars().all()
    return [AnalysisEventRead.model_validate(e) for e in events]


@router.get(
    "/api/v1/analyses/{analysis_id}/functions",
    response_model=List[DecompiledFunctionRead],
    tags=["Analyses"],
    summary="List decompiled and AI-annotated functions",
)
async def list_decompiled_functions(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    """
    Returns decompiled C/IL functions ranked by reverse-engineering importance.
    """
    stmt = (
        select(DecompiledFunctionModel)
        .where(DecompiledFunctionModel.analysis_id == analysis_id)
        .order_by(desc(DecompiledFunctionModel.importance_score), DecompiledFunctionModel.address.asc())
    )
    result = await db.execute(stmt)
    functions = result.scalars().all()
    return [DecompiledFunctionRead.model_validate(f) for f in functions]

# ==============================================================================
# 6. Multi-Agent Orchestration & SSE Streaming
# ==============================================================================

@router.post(
    "/api/v1/analyses/{analysis_id}/run-agents",
    tags=["Agents"],
    summary="Start the multi-agent analysis loop",
)
async def start_agents(
    analysis_id: UUID,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(AnalysisModel).where(AnalysisModel.id == analysis_id)
    result = await db.execute(stmt)
    analysis = result.scalars().first()
    
    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis not found"
        )
        
    if analysis.status != AnalysisStatus.READY_FOR_AGENTS.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Analysis is not READY_FOR_AGENTS (current: {analysis.status})"
        )
        
    # Start orchestrator in background task via task_runner
    background_tasks.add_task(task_runner.run_agents_task, analysis.id)
    
    return {"message": "Agent orchestration started", "analysis_id": str(analysis_id)}


@router.get(
    "/api/v1/analyses/{analysis_id}/stream",
    tags=["Agents"],
    summary="Stream agent execution logs via Server-Sent Events (SSE)",
)
async def stream_agent_logs(analysis_id: UUID):
    analysis_id_str = str(analysis_id)
    
    async def event_generator():
        queue = sse_manager.add_listener(analysis_id_str)
        try:
            while True:
                message = await queue.get()
                yield message
        except asyncio.CancelledError:
            sse_manager.remove_listener(analysis_id_str, queue)
            
    return StreamingResponse(event_generator(), media_type="text/event-stream")

@router.get(
    "/api/v1/analyses/{analysis_id}/report",
    response_model=ReportRead,
    tags=["Analyses"],
    summary="Get the final synthesized report for an analysis",
)
async def get_analysis_report(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(ReportModel).where(ReportModel.analysis_id == analysis_id)
    result = await db.execute(stmt)
    report = result.scalars().first()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not generated yet."
        )
        
    return report

@router.get(
    "/api/v1/analyses/{analysis_id}/report.pdf",
    tags=["Analyses"],
    summary="Download the final synthesized report as a PDF",
)
async def download_analysis_report_pdf(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    stmt_report = select(ReportModel).where(ReportModel.analysis_id == analysis_id)
    res_report = await db.execute(stmt_report)
    report = res_report.scalars().first()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not generated yet."
        )

    stmt_analysis = (
        select(AnalysisModel)
        .where(AnalysisModel.id == analysis_id)
        .options(selectinload(AnalysisModel.knowledge_nodes))
    )
    res_analysis = await db.execute(stmt_analysis)
    analysis = res_analysis.scalars().first()

    from app.export.pdf_generator import generate_report_pdf
    pdf_buffer = generate_report_pdf(analysis, report)
    
    return StreamingResponse(
        pdf_buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="MAREA_Report_{analysis.sample_sha256[:8]}.pdf"'
        }
    )


@router.get(
    "/api/v1/analyses/{analysis_id}/rules/yara",
    tags=["Detection Engineering"],
    summary="Download the generated YARA rule as a .yar file",
)
async def download_yara_rule(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    stmt = (
        select(ReportModel, AnalysisModel.sample_sha256)
        .join(AnalysisModel, ReportModel.analysis_id == AnalysisModel.id)
        .where(ReportModel.analysis_id == analysis_id)
    )
    res = await db.execute(stmt)
    row = res.first()
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report or analysis not found.",
        )
    report, sample_sha256 = row
    detection_rules = report.detection_rules or {}
    yara_rule_data = detection_rules.get("yara", {})
    if not yara_rule_data.get("applicable", False) or not yara_rule_data.get("rule"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="YARA rule is not applicable or not available for this analysis.",
        )

    rule_content = yara_rule_data["rule"]
    filename = f"MAREA_{sample_sha256[:8]}.yar"
    return Response(
        content=rule_content,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get(
    "/api/v1/analyses/{analysis_id}/rules/sigma",
    tags=["Detection Engineering"],
    summary="Download the generated Sigma rule as a .yml file",
)
async def download_sigma_rule(
    analysis_id: UUID,
    db: AsyncSession = Depends(get_db),
):
    stmt = (
        select(ReportModel, AnalysisModel.sample_sha256)
        .join(AnalysisModel, ReportModel.analysis_id == AnalysisModel.id)
        .where(ReportModel.analysis_id == analysis_id)
    )
    res = await db.execute(stmt)
    row = res.first()
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report or analysis not found.",
        )
    report, sample_sha256 = row
    detection_rules = report.detection_rules or {}
    sigma_rule_data = detection_rules.get("sigma", {})
    if not sigma_rule_data.get("applicable", False) or not sigma_rule_data.get("rule"):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sigma rule is not applicable or not available for this analysis.",
        )

    rule_content = sigma_rule_data["rule"]
    filename = f"MAREA_{sample_sha256[:8]}.yml"
    return Response(
        content=rule_content,
        media_type="text/yaml; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


