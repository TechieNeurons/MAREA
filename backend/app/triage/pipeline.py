"""
Deterministic Triage Orchestrator & Dual-Graph Hydration Engine for MAREA.
Executes non-AI static analysis, recursive child artifact extraction, and
initial Knowledge Graph hydration with verified Evidence Anchors.
"""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import (
    AnalysisStatus,
    ArtifactEdgeType,
    EvidenceAnchor,
    KnowledgeNodeType,
    VerdictEnum,
)
from app.db.orm import AnalysisModel, ArtifactModel, KnowledgeNodeModel
from app.services.quarantine import quarantine_service
from app.triage.archive_extractor import (
    ArchiveExtractionError,
    InvalidPasswordError,
    extract_archive,
)
from app.triage.doc_analyzer import DocumentAnalyzer
from app.triage.elf_analyzer import ELFAnalyzer
from app.triage.entropy import calculate_entropy, sliding_window_entropy
from app.triage.pe_analyzer import PEAnalyzer
from app.triage.signatures import is_valid_ioc_domain, signature_engine

logger = logging.getLogger("marea.triage.pipeline")

MAX_RECURSION_DEPTH = 4


def route_file_format(data: bytes, filename: str) -> str:
    """
    Identifies binary / document format using magic headers and libmagic.
    """
    if len(data) >= 2 and data.startswith(b"MZ"):
        return "PE"
    if len(data) >= 4 and data.startswith(b"\x7fELF"):
        return "ELF"
    if len(data) >= 4 and data.startswith(b"%PDF"):
        return "PDF"
    if len(data) >= 8 and data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "OFFICE_DOC"
    if len(data) >= 4 and (data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06") or data.startswith(b"PK\x07\x08")):
        fn_lower = filename.lower()
        if any(fn_lower.endswith(ext) for ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm")):
            return "OFFICE_DOC"
        if b"[Content_Types].xml" in data[:2048] or b"word/" in data[:2048] or b"xl/" in data[:2048]:
            return "OFFICE_DOC"
        return "ZIP"

    # Fallback to python-magic
    try:
        import magic
        mime = magic.from_buffer(data[:4096], mime=True)
        if "dosexec" in mime or "x-msdownload" in mime:
            return "PE"
        if "x-executable" in mime or "x-sharedlib" in mime:
            return "ELF"
        if "pdf" in mime:
            return "PDF"
        if any(t in mime for t in ("msword", "officedocument", "ms-excel", "ms-powerpoint", "x-ole-storage")):
            return "OFFICE_DOC"
        if "zip" in mime:
            return "ZIP"
        if "text/" in mime:
            return "SCRIPT_OR_TEXT"
    except Exception:
        pass

    if filename.lower().endswith(".zip"):
        return "ZIP"

    # Fallback to text check
    try:
        data[:512].decode("utf-8")
        return "SCRIPT_OR_TEXT"
    except UnicodeDecodeError:
        return "RAW_BLOB"


class TriagePipeline:
    """
    Deterministic triage coordinator:
    1. Routes artifacts to format analyzers.
    2. Performs entropy, YARA, IOC string extraction, and CAPA mapping.
    3. Spawns child artifacts recursively (macros, carved PEs, high-entropy resources).
    4. Populates the Knowledge Graph with grounded EvidenceAnchors.
    5. Transitions Analysis state: PENDING_TRIAGE -> TRIAGING -> READY_FOR_AGENTS.
    """

    def __init__(self, db: AsyncSession):
        self.db = db
        self.seen_sha256s: Set[str] = set()
        self.created_knowledge_keys: Set[Tuple[str, str]] = set()

    async def execute(self, analysis_id: UUID) -> None:
        """
        Executes complete deterministic triage workflow for an analysis session.
        """
        logger.info(f"Starting deterministic triage pipeline for analysis '{analysis_id}'")

        # 1. Mark analysis as TRIAGING
        analysis_stmt = select(AnalysisModel).where(AnalysisModel.id == analysis_id)
        res = await self.db.execute(analysis_stmt)
        analysis = res.scalars().first()
        if not analysis:
            logger.error(f"Analysis '{analysis_id}' not found. Aborting triage.")
            return

        analysis.status = AnalysisStatus.TRIAGING.value
        await self.db.commit()

        root_art_id: Optional[UUID] = None
        try:
            # Load existing artifacts
            art_stmt = (
                select(ArtifactModel)
                .where(ArtifactModel.analysis_id == analysis_id)
                .order_by(ArtifactModel.artifact_index)
            )
            art_res = await self.db.execute(art_stmt)
            existing_artifacts = list(art_res.scalars().all())

            for art in existing_artifacts:
                self.seen_sha256s.add(art.sha256)

            # Find root artifact (index 0 or edge_type ROOT)
            root_art = existing_artifacts[0] if existing_artifacts else None
            if not root_art:
                raise ValueError(f"Analysis '{analysis_id}' has no root artifact.")
            root_art_id = root_art.id

            # 2. Run recursive triage starting from root artifact
            has_malicious_indicators = False
            has_suspicious_indicators = False

            await self._triage_artifact_recursive(
                analysis=analysis,
                artifact=root_art,
                depth=0,
            )

            # Check if any high-confidence findings justify updating verdict
            kn_stmt = select(KnowledgeNodeModel).where(KnowledgeNodeModel.analysis_id == analysis_id)
            kn_res = await self.db.execute(kn_stmt)
            nodes = list(kn_res.scalars().all())

            for n in nodes:
                if n.node_type == KnowledgeNodeType.IOC.value:
                    if "EICAR" in n.label or "Malware" in n.label:
                        has_malicious_indicators = True
                elif n.node_type == KnowledgeNodeType.CAPABILITY.value:
                    if any(t in n.label for t in ("Process Injection", "Hidden Staging", "Auto-Execution")):
                        has_suspicious_indicators = True

            # Set initial verdict
            if has_malicious_indicators:
                analysis.verdict = VerdictEnum.MALICIOUS.value
                analysis.confidence_score = 0.95
            elif has_suspicious_indicators:
                analysis.verdict = VerdictEnum.SUSPICIOUS.value
                analysis.confidence_score = 0.75

            # 3. Transition status to READY_FOR_AGENTS
            analysis.status = AnalysisStatus.READY_FOR_AGENTS.value
            await self.db.commit()
            logger.info(f"Deterministic triage completed for analysis '{analysis_id}'. Status: READY_FOR_AGENTS")

        except Exception as exc:
            logger.error(f"Triage pipeline failed for analysis '{analysis_id}': {exc}", exc_info=True)
            await self.db.rollback()
            try:
                # Update status to FAILED with error context
                stmt_fail = (
                    update(AnalysisModel)
                    .where(AnalysisModel.id == analysis_id)
                    .values(status=AnalysisStatus.FAILED.value)
                )
                await self.db.execute(stmt_fail)
                if root_art_id:
                    stmt_art = (
                        update(ArtifactModel)
                        .where(ArtifactModel.id == root_art_id)
                        .values(triage_metadata={"error": str(exc), "status": "FAILED"})
                    )
                    await self.db.execute(stmt_art)
                await self.db.commit()
            except Exception as ex_fail:
                logger.error(f"Failed to record FAILED status for analysis '{analysis_id}': {ex_fail}", exc_info=True)

    async def _triage_artifact_recursive(
        self,
        analysis: AnalysisModel,
        artifact: ArtifactModel,
        depth: int,
    ) -> None:
        """
        Triages an individual artifact and recursively processes any spawned children.
        """
        logger.info(
            f"Triaging artifact #{artifact.artifact_index} (id={artifact.id}, "
            f"sha256={artifact.sha256[:12]}..., depth={depth})"
        )

        storage_path = Path(artifact.storage_path)
        if not storage_path.exists():
            logger.error(f"Artifact storage file '{storage_path}' not found on disk.")
            return

        data = storage_path.read_bytes()
        filename = (artifact.metadata_json or {}).get("original_filename", "sample.bin")

        # 1. Format Routing
        fmt = route_file_format(data, filename)

        # 2. Entropy Analysis
        sliding_ent = sliding_window_entropy(data)

        # 3. Format-Specific Deep Deconstruction
        format_findings: Dict[str, Any] = {}
        extractable_children: List[Dict[str, Any]] = []

        if fmt == "PE":
            pe_analyzer = PEAnalyzer(data, filename=filename)
            format_findings = pe_analyzer.analyze()
            extractable_children.extend(pe_analyzer.extractable_children)
        elif fmt == "ELF":
            elf_analyzer = ELFAnalyzer(data, filename=filename)
            format_findings = elf_analyzer.analyze()
            extractable_children.extend(elf_analyzer.extractable_children)
        elif fmt in ("OFFICE_DOC", "PDF"):
            doc_analyzer = DocumentAnalyzer(data, filename=filename)
            format_findings = doc_analyzer.analyze()
            extractable_children.extend(doc_analyzer.extractable_children)
        elif fmt == "ZIP":
            archive_pwd = (artifact.metadata_json or {}).get("archive_password")
            if not archive_pwd and analysis.artifacts:
                archive_pwd = (analysis.artifacts[0].metadata_json or {}).get("archive_password")

            extracted_files = extract_archive(data, password=archive_pwd)
            format_findings = {
                "format": "ZIP",
                "extracted_files_count": len(extracted_files),
                "file_names": [f["name"] for f in extracted_files],
            }
            for ef in extracted_files:
                extractable_children.append({
                    "data": ef["data"],
                    "name": ef["name"],
                    "edge_type": ArtifactEdgeType.EXTRACTED_FROM_ARCHIVE.value,
                    "source": f"ZIP Archive Extraction ({ef['name']})",
                })
        else:
            format_findings = {
                "format": fmt,
                "size_bytes": len(data),
            }

        # 4. YARA Signatures
        yara_matches = signature_engine.match_yara(data)

        # 5. Strings & IOCs
        iocs = signature_engine.extract_strings_and_iocs(data)

        # 6. CAPA Capabilities (PE / ELF)
        capa_capabilities = []
        if fmt in ("PE", "ELF"):
            capa_capabilities = signature_engine.analyze_capa(str(storage_path))

        # 7. Construct Triage Metadata
        triage_metadata: Dict[str, Any] = {
            "format": fmt,
            "overall_entropy": sliding_ent["overall_entropy"],
            "is_high_entropy": sliding_ent["is_high_entropy"],
            "high_entropy_regions_count": sliding_ent["high_entropy_regions_count"],
            "format_details": format_findings,
            "yara_matches_count": len(yara_matches),
            "yara_matches": yara_matches,
            "iocs": {
                "urls": iocs["urls"],
                "ips": iocs["ips"],
                "domains": iocs["domains"],
                "registry_keys": iocs["registry_keys"],
                "suspicious_commands": iocs["suspicious_commands"],
                "base64_count": len(iocs["base64_blobs"]),
            },
            "capa_capabilities_count": len(capa_capabilities),
            "capa_capabilities": capa_capabilities,
        }

        # Save triage_metadata to the artifact record
        artifact.triage_metadata = triage_metadata
        await self.db.flush()

        # 8. Knowledge Graph Hydration
        await self._hydrate_knowledge_graph(
            analysis_id=analysis.id,
            artifact=artifact,
            yara_matches=yara_matches,
            iocs=iocs,
            format_findings=format_findings,
            capa_capabilities=capa_capabilities,
            sliding_ent=sliding_ent,
        )

        # 9. Child Artifact Extraction & Recursive Triage
        if depth < MAX_RECURSION_DEPTH and extractable_children:
            for child in extractable_children:
                child_data = child.get("data")
                if not child_data:
                    continue

                child_sha = hashlib.sha256(child_data).hexdigest()
                if child_sha in self.seen_sha256s:
                    logger.debug(f"Child artifact {child_sha[:12]}... already exists; skipping extraction.")
                    continue

                self.seen_sha256s.add(child_sha)

                # Save child bytes into quarantine
                child_name = child.get("name", "extracted_payload.bin")
                q_res = quarantine_service.quarantine_bytes(
                    data=child_data,
                    original_filename=child_name,
                    custom_metadata={
                        "parent_artifact_id": str(artifact.id),
                        "parent_sha256": artifact.sha256,
                        "extraction_source": child.get("source", "Triage Extraction"),
                    },
                )

                # Get count of artifacts for next index
                count_stmt = select(ArtifactModel).where(ArtifactModel.analysis_id == analysis.id)
                count_res = await self.db.execute(count_stmt)
                current_count = len(list(count_res.scalars().all()))

                edge_type = child.get("edge_type", ArtifactEdgeType.EXTRACTED_RESOURCE.value)

                child_model = ArtifactModel(
                    analysis_id=analysis.id,
                    artifact_index=current_count,
                    parent_artifact_id=artifact.id,
                    edge_type=edge_type,
                    sha256=q_res.sha256,
                    md5=q_res.md5,
                    size_bytes=q_res.size_bytes,
                    mime_type=q_res.mime_type,
                    file_type=q_res.file_type,
                    storage_path=q_res.storage_path,
                    metadata_json=q_res.metadata,
                    triage_metadata={},
                )
                self.db.add(child_model)
                await self.db.flush()

                logger.info(
                    f"Spawned child artifact #{child_model.artifact_index} "
                    f"({edge_type}, sha256={child_model.sha256[:12]}...) from parent #{artifact.artifact_index}"
                )

                # Recursively triage child artifact
                await self._triage_artifact_recursive(
                    analysis=analysis,
                    artifact=child_model,
                    depth=depth + 1,
                )

    async def _hydrate_knowledge_graph(
        self,
        analysis_id: UUID,
        artifact: ArtifactModel,
        yara_matches: List[Dict[str, Any]],
        iocs: Dict[str, Any],
        format_findings: Dict[str, Any],
        capa_capabilities: List[Dict[str, Any]],
        sliding_ent: Dict[str, Any],
    ) -> None:
        """
        Populates KnowledgeNode records with unforgeable EvidenceAnchor provenance.
        """
        # A. YARA Rule Matches -> KnowledgeNode
        for y_match in yara_matches:
            rule_name = y_match["rule_name"]
            meta = y_match.get("meta", {})
            cat = meta.get("category", "IOC")
            node_type = (
                KnowledgeNodeType.IOC.value
                if cat == "IOC"
                else KnowledgeNodeType.CAPABILITY.value
                if cat == "Capability"
                else KnowledgeNodeType.ANTI_ANALYSIS.value
            )

            # Get matched snippet and offset
            strings = y_match.get("strings_matched", [])
            offset_str = f"offset:{strings[0]['offset']}" if strings else "offset:0x0"
            snippet_str = strings[0]["matched_snippet"] if strings else rule_name

            node_key = (node_type, f"YARA:{rule_name}")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                node = KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=node_type,
                    label=f"YARA: {rule_name}",
                    properties={
                        "rule_name": rule_name,
                        "tags": y_match.get("tags", []),
                        "meta": meta,
                        "source": "YARA Engine",
                    },
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": offset_str,
                        "snippet": snippet_str,
                        "description": meta.get("description", f"Matched YARA signature {rule_name}"),
                    },
                )
                self.db.add(node)

        # B. Extracted Network IOCs (URLs, IPs, Domains)
        for url in iocs.get("urls", [])[:15]:
            node_key = (KnowledgeNodeType.IOC.value, f"URL:{url}")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                self.db.add(KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.IOC.value,
                    label=f"URL: {url[:200]}",
                    properties={"type": "URL", "value": url},
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": "strings:regex",
                        "snippet": url[:200],
                        "description": "Extracted remote URL endpoint",
                    },
                ))

        for ip in iocs.get("ips", [])[:15]:
            node_key = (KnowledgeNodeType.IOC.value, f"IP:{ip}")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                self.db.add(KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.IOC.value,
                    label=f"IPv4: {ip}",
                    properties={"type": "IPv4", "value": ip},
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": "strings:regex",
                        "snippet": ip,
                        "description": "Extracted external IPv4 address",
                    },
                ))

        for dom in iocs.get("domains", [])[:15]:
            if not is_valid_ioc_domain(dom):
                continue
            node_key = (KnowledgeNodeType.IOC.value, f"Domain:{dom}")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                self.db.add(KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.IOC.value,
                    label=f"Domain: {dom}",
                    properties={"type": "Domain", "value": dom},
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": "strings:regex",
                        "snippet": dom,
                        "description": "Extracted external domain name",
                    },
                ))

        # C. Format Heuristics (Injection APIs, W+X Memory, Anti-Debug, Packing)
        heuristics = format_findings.get("heuristics", {})
        injection_apis = heuristics.get("injection_apis", [])
        if injection_apis:
            node_key = (KnowledgeNodeType.CAPABILITY.value, "Process Injection APIs")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                self.db.add(KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.CAPABILITY.value,
                    label="Capability: Process Injection",
                    properties={"apis": injection_apis, "mitre_attck": "T1055"},
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": "pe:imports",
                        "snippet": ", ".join(injection_apis),
                        "description": "Imports Win32 APIs associated with cross-process memory allocation and thread manipulation",
                    },
                ))

        anti_debug = heuristics.get("anti_debug_apis", [])
        if anti_debug:
            node_key = (KnowledgeNodeType.ANTI_ANALYSIS.value, "Anti-Debugging APIs")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                self.db.add(KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.ANTI_ANALYSIS.value,
                    label="Anti-Analysis: Debugger Detection",
                    properties={"apis": anti_debug, "mitre_attck": "T1497"},
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": "pe:imports",
                        "snippet": ", ".join(anti_debug),
                        "description": "Imports Win32 APIs used to detect interactive analysis environments",
                    },
                ))

        wx_sections = heuristics.get("wx_sections", [])
        if wx_sections:
            node_key = (KnowledgeNodeType.ANTI_ANALYSIS.value, "W+X Memory Sections")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                self.db.add(KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.ANTI_ANALYSIS.value,
                    label="Anti-Analysis: Writable & Executable Sections",
                    properties={"sections": wx_sections},
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": f"section:{wx_sections[0]}",
                        "snippet": f"Sections marked W+X: {', '.join(wx_sections)}",
                        "description": "Contains self-modifying or unpacker memory regions with both write and execute permissions",
                    },
                ))

        # D. Macro Auto-Exec Triggers
        auto_exec = format_findings.get("auto_exec_triggers", [])
        if auto_exec:
            node_key = (KnowledgeNodeType.CAPABILITY.value, "Office Auto-Execution Macros")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                self.db.add(KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.CAPABILITY.value,
                    label="Capability: Office Macro Auto-Execution",
                    properties={"triggers": auto_exec, "mitre_attck": "T1204.002"},
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": "doc:vba_macros",
                        "snippet": ", ".join(auto_exec),
                        "description": "Contains VBA macro auto-execution triggers that execute arbitrary code on document open",
                    },
                ))

        # E. High Entropy Region (> 7.5) -> AntiAnalysis Packing Node
        # Only flag for executable/binary files, NOT for ZIP or compressed archives
        is_archive = any(t in (artifact.file_type or "").upper() for t in ("ZIP", "ARCHIVE", "COMPRESSED", "TAR", "7Z"))
        if not is_archive and sliding_ent.get("overall_entropy", 0.0) >= 7.2:
            node_key = (KnowledgeNodeType.ANTI_ANALYSIS.value, "High Entropy Packing")
            if node_key not in self.created_knowledge_keys:
                self.created_knowledge_keys.add(node_key)
                self.db.add(KnowledgeNodeModel(
                    analysis_id=analysis_id,
                    node_type=KnowledgeNodeType.ANTI_ANALYSIS.value,
                    label="Anti-Analysis: High Entropy Binary Packing",
                    properties={"entropy": sliding_ent["overall_entropy"]},
                    evidence={
                        "artifact_id": str(artifact.id),
                        "address_or_offset": "file:entropy",
                        "snippet": f"Overall Shannon entropy: {sliding_ent['overall_entropy']}",
                        "description": "Binary exhibits high Shannon entropy indicative of encryption or compression layers",
                    },
                ))

        await self.db.flush()
