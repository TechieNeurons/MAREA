"""
MAREA Multi-Agent Orchestration Engine.
Coordinates Planner, GhidraWorker, TransformWorker, Skeptic, and Reporter agents.
Enforces budget guardrails, updates the Dual-Graph state machine, exports Ghidra .gzf,
and streams real-time execution logs via Server-Sent Events (SSE).
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List, Optional
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.agents.llm_client import LLMMessage, call_llm
from app.agents.prompts import (
    GHIDRA_WORKER_SYSTEM_PROMPT,
    PLANNER_SYSTEM_PROMPT,
    REPORTER_SYSTEM_PROMPT,
    SKEPTIC_SYSTEM_PROMPT,
    TRANSFORM_WORKER_SYSTEM_PROMPT,
)
from app.agents.sse import sse_manager
from app.agents.tools import GHIDRA_TOOLS, TRANSFORM_TOOLS
from app.db.models import (
    AnalysisStatus,
    AnnotationStatus,
    EvidenceAnchor,
    GhidraAnnotationType,
    KnowledgeNodeType,
    LLMProfile,
    VerdictEnum,
)
from app.db.orm import (
    AnalysisModel,
    ArtifactModel,
    GhidraAnnotationModel,
    KnowledgeEdgeModel,
    KnowledgeNodeModel,
    ReportModel,
)
from app.workers.ghidra_bridge import GhidraBridge
from app.workers.python_sandbox import PythonSandboxWorker

logger = logging.getLogger("marea.agents.orchestrator")

MAX_PLANNER_TURNS = 12


async def run_orchestrator(analysis_id: UUID, db: AsyncSession) -> None:
    """
    Main autonomous orchestration loop for Phase 4.
    Transitions: READY_FOR_AGENTS -> ANALYZING -> VERIFYING -> REPORTING -> COMPLETED (or FAILED).
    """
    analysis_id_str = str(analysis_id)
    logger.info(f"Starting multi-agent orchestration for analysis {analysis_id}")

    # 1. Fetch Analysis with full graph state
    stmt = (
        select(AnalysisModel)
        .where(AnalysisModel.id == analysis_id)
        .options(
            selectinload(AnalysisModel.artifacts),
            selectinload(AnalysisModel.knowledge_nodes),
            selectinload(AnalysisModel.knowledge_edges),
            selectinload(AnalysisModel.ghidra_annotations),
        )
    )
    res = await db.execute(stmt)
    analysis = res.scalars().first()

    if not analysis:
        logger.error(f"Analysis '{analysis_id}' not found.")
        return

    if analysis.status != AnalysisStatus.READY_FOR_AGENTS.value:
        logger.warning(
            f"Analysis '{analysis_id}' status is '{analysis.status}', expected 'READY_FOR_AGENTS'. Aborting."
        )
        return

    profile = analysis.llm_profile

    # 2. Transition state to ANALYZING
    analysis.status = AnalysisStatus.ANALYZING.value
    await db.commit()
    await sse_manager.publish(
        analysis_id_str,
        "status_change",
        {"status": AnalysisStatus.ANALYZING.value, "analysis_id": analysis_id_str},
    )

    root_artifact = analysis.artifacts[0] if analysis.artifacts else None
    root_artifact_id = root_artifact.id if root_artifact else analysis.id

    ghidra_bridge = GhidraBridge(db=db)
    sandbox_worker = PythonSandboxWorker(db=db)

    try:
        # Build initial graph summary for Planner
        triage_meta = root_artifact.triage_metadata if root_artifact and root_artifact.triage_metadata else {}
        graph_summary = {
            "sample_name": analysis.sample_name,
            "sample_sha256": analysis.sample_sha256,
            "artifacts_count": len(analysis.artifacts),
            "file_type": root_artifact.file_type if root_artifact else "unknown",
            "size_bytes": root_artifact.size_bytes if root_artifact else 0,
            "entropy": triage_meta.get("entropy", {}),
            "yara_matches": triage_meta.get("yara_matches", []),
            "triage_summary": triage_meta.get("summary", {}),
            "existing_knowledge_nodes": [
                {"id": str(n.id), "type": n.node_type, "label": n.label}
                for n in analysis.knowledge_nodes
            ],
        }

        planner_messages: List[Dict[str, Any]] = [
            {"role": "system", "content": PLANNER_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Initial static triage metadata and Dual-Graph state:\n"
                    f"{json.dumps(graph_summary, indent=2)}\n\n"
                    f"Begin bottom-up static reverse engineering. Focus on dynamic API resolution, "
                    f"encrypted/obfuscated strings, and high-entropy code sections."
                ),
            },
        ]

        turn = 0
        is_complete = False

        # 3. Iterative Planner Loop (Budget Guardrails: max 12 turns)
        while not is_complete and turn < MAX_PLANNER_TURNS:
            turn += 1
            await sse_manager.publish(
                analysis_id_str,
                "agent_step",
                {"agent": "Planner", "turn": turn, "action": f"Planning turn {turn}/{MAX_PLANNER_TURNS}"},
            )

            planner_output = await call_llm(
                profile=profile,
                role="planner",
                messages=planner_messages,
                response_format=dict,
                temperature=0.2,
            )

            if not isinstance(planner_output, dict):
                planner_output = {}

            reasoning = planner_output.get("reasoning", "")
            is_complete = bool(planner_output.get("is_complete", False))
            tasks = planner_output.get("tasks", [])

            await sse_manager.publish(
                analysis_id_str,
                "agent_output",
                {
                    "agent": "Planner",
                    "turn": turn,
                    "reasoning": reasoning,
                    "tasks_count": len(tasks),
                    "is_complete": is_complete,
                },
            )

            # Record planner turn in context
            planner_messages.append({"role": "assistant", "content": json.dumps(planner_output)})

            if is_complete or not tasks:
                logger.info(f"Planner marked analysis complete at turn {turn}.")
                break

            # Execute tasks dispatched by Planner
            task_results: List[Dict[str, Any]] = []

            for task in tasks:
                agent_name = task.get("agent", "")
                instruction = task.get("instruction", "")
                target = str(task.get("target", ""))
                params = task.get("parameters", {})

                await sse_manager.publish(
                    analysis_id_str,
                    "agent_step",
                    {"agent": agent_name, "instruction": instruction, "target": target},
                )

                if agent_name == "GhidraWorker":
                    worker_res = await _execute_ghidra_worker(
                        analysis_id=analysis_id,
                        artifact_id=root_artifact_id,
                        instruction=instruction,
                        target=target,
                        profile=profile,
                        ghidra_bridge=ghidra_bridge,
                        db=db,
                    )
                    task_results.append({"agent": agent_name, "target": target, "result": worker_res})

                elif agent_name == "TransformWorker":
                    worker_res = await _execute_transform_worker(
                        analysis_id=analysis_id,
                        artifact_id=root_artifact_id,
                        instruction=instruction,
                        target=target,
                        profile=profile,
                        sandbox_worker=sandbox_worker,
                        db=db,
                    )
                    task_results.append({"agent": agent_name, "target": target, "result": worker_res})

            # Feed results back to Planner for next iteration
            planner_messages.append({
                "role": "user",
                "content": f"Worker task execution results for turn {turn}:\n{json.dumps(task_results, indent=2)}",
            })

        # 4. Verification Phase: Skeptic (Devil's Advocate)
        analysis.status = AnalysisStatus.VERIFYING.value
        await db.commit()
        await sse_manager.publish(
            analysis_id_str,
            "status_change",
            {"status": AnalysisStatus.VERIFYING.value, "analysis_id": analysis_id_str},
        )

        # Refresh analysis to include all new KnowledgeNodes
        await db.refresh(analysis, ["knowledge_nodes", "ghidra_annotations"])

        findings_for_skeptic = {
            "sample_name": analysis.sample_name,
            "sample_sha256": analysis.sample_sha256,
            "knowledge_nodes": [
                {
                    "type": kn.node_type,
                    "label": kn.label,
                    "evidence": kn.evidence,
                    "properties": kn.properties,
                }
                for kn in analysis.knowledge_nodes
            ],
            "annotations": [
                {"type": ann.annotation_type, "address": ann.address, "name": ann.target_name}
                for ann in analysis.ghidra_annotations
            ],
        }

        skeptic_messages = [
            {"role": "system", "content": SKEPTIC_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Rigorously interrogate the following accumulated findings against benign software explanations:\n"
                    f"{json.dumps(findings_for_skeptic, indent=2)}\n\n"
                    f"Provide the final verdict (BENIGN, SUSPICIOUS, MALICIOUS, OBFUSCATED_INDETERMINATE), "
                    f"confidence score (0.0 to 1.0), and detailed critique."
                ),
            },
        ]

        skeptic_output = await call_llm(
            profile=profile,
            role="skeptic",
            messages=skeptic_messages,
            response_format=dict,
            temperature=0.0,
        )

        if not isinstance(skeptic_output, dict):
            skeptic_output = {}

        raw_verdict = skeptic_output.get("verdict", "SUSPICIOUS")
        try:
            verdict_enum = VerdictEnum(raw_verdict)
        except ValueError:
            verdict_enum = VerdictEnum.SUSPICIOUS

        confidence = float(skeptic_output.get("confidence_score", 0.5))
        skeptic_critique = skeptic_output.get("skeptic_critique", {})

        analysis.verdict = verdict_enum.value
        analysis.confidence_score = confidence
        await db.commit()

        await sse_manager.publish(
            analysis_id_str,
            "agent_output",
            {
                "agent": "Skeptic",
                "verdict": verdict_enum.value,
                "confidence_score": confidence,
                "critique": skeptic_critique,
            },
        )

        # 5. Apply Ghidra Annotations and Export .gzf
        gzf_path: Optional[str] = None
        stmt_ann = select(GhidraAnnotationModel).where(
            GhidraAnnotationModel.analysis_id == analysis_id,
            GhidraAnnotationModel.status == AnnotationStatus.PROPOSED.value,
        )
        res_ann = await db.execute(stmt_ann)
        pending_annotations = res_ann.scalars().all()

        is_pe_or_elf = root_artifact and root_artifact.file_type and ("PE" in root_artifact.file_type or "ELF" in root_artifact.file_type)
        if root_artifact_id and (pending_annotations or is_pe_or_elf):
            formatted_annotations = [
                {
                    "type": a.annotation_type,
                    "address": a.address,
                    "value": a.target_name or a.target_type or a.comment_text or "",
                    "target_name": a.target_name,
                    "target_type": a.target_type,
                    "comment_text": a.comment_text,
                }
                for a in pending_annotations
            ]
            try:
                export_res = await ghidra_bridge.annotate_and_export(
                    analysis_id=analysis_id,
                    artifact_id=root_artifact_id,
                    annotations=formatted_annotations,
                )
                gzf_path = export_res.get("gzf_path")
                for a in pending_annotations:
                    a.status = AnnotationStatus.APPLIED.value
                await db.commit()
                await sse_manager.publish(
                    analysis_id_str,
                    "agent_step",
                    {"agent": "GhidraWorker", "action": f"Exported .gzf archive to {gzf_path}"},
                )
            except Exception as exp_err:
                logger.warning(f"Failed to export Ghidra .gzf archive: {exp_err}")

        # 6. Reporting Phase: Reporter
        analysis.status = AnalysisStatus.REPORTING.value
        await db.commit()
        await sse_manager.publish(
            analysis_id_str,
            "status_change",
            {"status": AnalysisStatus.REPORTING.value, "analysis_id": analysis_id_str},
        )

        reporter_messages = [
            {"role": "system", "content": REPORTER_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Synthesize the verified findings and Skeptic evaluation into a structured report:\n"
                    f"Sample: {analysis.sample_name} (SHA256: {analysis.sample_sha256})\n"
                    f"Final Verdict: {verdict_enum.value} (Confidence: {confidence})\n"
                    f"Skeptic Critique: {json.dumps(skeptic_critique, indent=2)}\n"
                    f"Knowledge Nodes: {json.dumps(findings_for_skeptic['knowledge_nodes'], indent=2)}\n\n"
                    f"Generate a valid Mermaid.js diagram illustrating control flow or payload unpacking, "
                    f"along with executive summary, MITRE ATT&CK techniques, and deduplicated IOCs."
                ),
            },
        ]

        reporter_output = await call_llm(
            profile=profile,
            role="reporter",
            messages=reporter_messages,
            response_format=dict,
            temperature=0.1,
        )

        if not isinstance(reporter_output, dict):
            reporter_output = {}

        exec_summary = reporter_output.get(
            "executive_summary",
            f"Static multi-agent analysis determined sample '{analysis.sample_name}' is {verdict_enum.value}."
        )
        tactics = reporter_output.get("tactics_techniques", [])
        iocs = reporter_output.get("indicators_of_compromise", [])
        mermaid_code = reporter_output.get("mermaid_diagram") or (
            "flowchart TD\n    A[Ingest Sample] --> B[Static Triage]\n    B --> C[Agent Analysis]\n    C --> D[Final Verdict]"
        )

        # Build graph snapshots for the report
        artifact_snapshot = {
            "total_artifacts": len(analysis.artifacts),
            "artifacts": [{"id": str(a.id), "sha256": a.sha256, "edge_type": a.edge_type} for a in analysis.artifacts],
        }
        knowledge_snapshot = {
            "total_nodes": len(analysis.knowledge_nodes),
            "nodes": [{"id": str(n.id), "type": n.node_type, "label": n.label} for n in analysis.knowledge_nodes],
            "mermaid_diagram": mermaid_code,
        }

        report = ReportModel(
            analysis_id=analysis_id,
            verdict=verdict_enum.value,
            confidence_score=confidence,
            summary=exec_summary[:500],
            executive_summary=exec_summary,
            tactics_techniques=tactics,
            indicators_of_compromise=iocs,
            skeptic_critique=skeptic_critique,
            artifact_graph_snapshot=artifact_snapshot,
            knowledge_graph_snapshot=knowledge_snapshot,
            gzf_export_path=gzf_path,
        )
        db.add(report)

        # 7. Final Completion
        analysis.status = AnalysisStatus.COMPLETED.value
        await db.commit()
        await db.refresh(report)

        await sse_manager.publish(
            analysis_id_str,
            "status_change",
            {"status": AnalysisStatus.COMPLETED.value, "analysis_id": analysis_id_str, "report_id": str(report.id)},
        )
        logger.info(f"Multi-agent analysis {analysis_id} successfully completed. Verdict={verdict_enum.value}")

    except Exception as exc:
        logger.error(f"Orchestration loop failed for analysis {analysis_id}: {exc}", exc_info=True)
        analysis.status = AnalysisStatus.FAILED.value
        await db.commit()
        await sse_manager.publish(
            analysis_id_str,
            "status_change",
            {"status": AnalysisStatus.FAILED.value, "error": str(exc)},
        )


async def _execute_ghidra_worker(
    analysis_id: UUID,
    artifact_id: UUID,
    instruction: str,
    target: str,
    profile: Union[LLMProfile, str],
    ghidra_bridge: GhidraBridge,
    db: AsyncSession,
) -> Dict[str, Any]:
    """Handles tool calls and reasoning for GhidraWorker."""
    worker_messages = [
        {"role": "system", "content": GHIDRA_WORKER_SYSTEM_PROMPT},
        {"role": "user", "content": f"Task: {instruction}\nTarget: {target}"},
    ]

    try:
        response = await call_llm(
            profile=profile,
            role="worker",
            messages=worker_messages,
            tools=GHIDRA_TOOLS,
        )
    except Exception as e:
        logger.warning(f"GhidraWorker call failed: {e}")
        return {"status": "error", "error": str(e)}

    tool_results: List[Dict[str, Any]] = []

    if isinstance(response, LLMMessage) and response.tool_calls:
        for tc in response.tool_calls:
            func = tc.get("function", {})
            name = func.get("name")
            args_raw = func.get("arguments", "{}")
            args = json.loads(args_raw) if isinstance(args_raw, str) else (args_raw or {})

            try:
                if name == "decompile_function":
                    addr = args.get("address_or_name", target)
                    res = await ghidra_bridge.decompile(analysis_id, artifact_id, addr)
                    tool_results.append({"tool": name, "output": res.get("decompiled_c", "")[:500]})

                elif name == "get_xrefs":
                    addr = args.get("address", target)
                    res = await ghidra_bridge.xrefs(analysis_id, artifact_id, addr)
                    tool_results.append({"tool": name, "output": res})

                elif name == "read_bytes":
                    addr = args.get("address_or_offset", target)
                    size = int(args.get("length", 64))
                    res = await ghidra_bridge.read_bytes(analysis_id, artifact_id, addr, size)
                    tool_results.append({"tool": name, "output": res})

                elif name == "list_functions":
                    res = await ghidra_bridge.list_functions(analysis_id, artifact_id)
                    tool_results.append({"tool": name, "functions": res[:100]})

                elif name == "add_knowledge_node":
                    node_type = args.get("node_type", KnowledgeNodeType.CAPABILITY.value)
                    label = args.get("label", "Discovered Artifact")
                    addr_or_off = args.get("address_or_offset", target or "0x0")
                    snippet = args.get("snippet", "")
                    desc = args.get("description")
                    props = args.get("properties", {})

                    kn = KnowledgeNodeModel(
                        analysis_id=analysis_id,
                        node_type=node_type,
                        label=label,
                        properties=props,
                        evidence={
                            "artifact_id": str(artifact_id),
                            "address_or_offset": addr_or_off,
                            "snippet": snippet,
                            "description": desc,
                        },
                    )
                    db.add(kn)
                    await db.flush()
                    tool_results.append({"tool": name, "node_id": str(kn.id), "label": label})

                elif name == "add_annotation":
                    ann_type = args.get("annotation_type", GhidraAnnotationType.RENAME_FUNCTION.value)
                    addr = args.get("address", target or "0x0")
                    t_name = args.get("target_name")
                    t_type = args.get("target_type")
                    c_text = args.get("comment_text")

                    ann = GhidraAnnotationModel(
                        analysis_id=analysis_id,
                        artifact_id=artifact_id,
                        annotation_type=ann_type,
                        address=addr,
                        target_name=t_name,
                        target_type=t_type,
                        comment_text=c_text,
                        status=AnnotationStatus.PROPOSED.value,
                    )
                    db.add(ann)
                    await db.flush()
                    tool_results.append({"tool": name, "annotation_id": str(ann.id), "type": ann_type})

            except Exception as tool_err:
                logger.warning(f"GhidraWorker tool {name} execution failed: {tool_err}")
                tool_results.append({"tool": name, "error": str(tool_err)})

    content = response.content if isinstance(response, LLMMessage) else str(response)
    return {"status": "ok", "summary": content, "tools_executed": tool_results}


async def _execute_transform_worker(
    analysis_id: UUID,
    artifact_id: UUID,
    instruction: str,
    target: str,
    profile: Union[LLMProfile, str],
    sandbox_worker: PythonSandboxWorker,
    db: AsyncSession,
) -> Dict[str, Any]:
    """Handles script generation and sandbox execution for TransformWorker."""
    worker_messages = [
        {"role": "system", "content": TRANSFORM_WORKER_SYSTEM_PROMPT},
        {"role": "user", "content": f"Task: {instruction}\nTarget: {target}"},
    ]

    try:
        response = await call_llm(
            profile=profile,
            role="worker",
            messages=worker_messages,
            tools=TRANSFORM_TOOLS,
        )
    except Exception as e:
        logger.warning(f"TransformWorker call failed: {e}")
        return {"status": "error", "error": str(e)}

    tool_results: List[Dict[str, Any]] = []

    if isinstance(response, LLMMessage) and response.tool_calls:
        for tc in response.tool_calls:
            func = tc.get("function", {})
            name = func.get("name")
            args_raw = func.get("arguments", "{}")
            args = json.loads(args_raw) if isinstance(args_raw, str) else (args_raw or {})

            if name == "execute_python_script":
                script_code = args.get("script_code", "")
                offset = int(args.get("offset", 0))
                length = args.get("length")
                if length is not None:
                    length = int(length)

                try:
                    res = await sandbox_worker.execute_script(
                        analysis_id=analysis_id,
                        artifact_id=artifact_id,
                        script_code=script_code,
                        offset=offset,
                        length=length,
                    )
                    tool_results.append({
                        "tool": name,
                        "success": res.get("success", False),
                        "stdout": res.get("stdout", "")[:300],
                        "spawned_artifact_id": str(res["spawned_artifact_id"]) if res.get("spawned_artifact_id") else None,
                    })
                except Exception as sb_err:
                    logger.warning(f"Sandbox execution failed: {sb_err}")
                    tool_results.append({"tool": name, "error": str(sb_err)})

    content = response.content if isinstance(response, LLMMessage) else str(response)
    return {"status": "ok", "summary": content, "tools_executed": tool_results}
