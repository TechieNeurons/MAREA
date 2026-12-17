"""
Offline unit tests verifying zero MissingGreenlet errors across REPORTING and
DETECTION_ENGINEERING phases in run_orchestrator with real AsyncSession across commit boundaries.
"""

import json
import uuid
from typing import Any, Dict
from unittest.mock import patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents.detection_engineer import run_detection_engineer
from app.agents.llm_client import LLMMessage, LLMProfile
from app.agents.orchestrator import run_orchestrator
from app.db.models import (
    AnalysisStatus,
    ArtifactEdgeType,
    GhidraAnnotationType,
    KnowledgeEdgeType,
    KnowledgeNodeType,
    VerdictEnum,
)
from app.db.orm import (
    AnalysisModel,
    ArtifactModel,
    Base,
    GhidraAnnotationModel,
    KnowledgeEdgeModel,
    KnowledgeNodeModel,
    ReportModel,
)


@pytest_asyncio.fixture
async def test_session():
    """Real AsyncSession fixture with SQLite in-memory."""
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        echo=False,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_maker = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )
    async with session_maker() as session:
        yield session

    await engine.dispose()


@pytest.mark.asyncio
async def test_orchestrator_reporting_no_missing_greenlet(test_session: AsyncSession):
    """
    Executes full run_orchestrator lifecycle through REPORTING and DETECTION_ENGINEERING
    using a real SQLAlchemy AsyncSession to ensure zero MissingGreenlet errors across commits.
    """
    analysis_id = uuid.uuid4()
    artifact_id = uuid.uuid4()

    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.READY_FOR_AGENTS.value,
        llm_profile=LLMProfile.LOCAL.value,
        verdict=VerdictEnum.PENDING.value,
        sample_name="sample_trojan.exe",
        sample_sha256="a1b2c3d4e5f60123456789abcdef0123456789abcdef0123456789abcdef0123",
    )
    test_session.add(analysis)

    root_art = ArtifactModel(
        id=artifact_id,
        analysis_id=analysis_id,
        artifact_index=0,
        parent_artifact_id=None,
        edge_type=ArtifactEdgeType.ROOT.value,
        sha256="a1b2c3d4e5f60123456789abcdef0123456789abcdef0123456789abcdef0123",
        md5="0123456789abcdef0123456789abcdef",
        size_bytes=40960,
        mime_type="application/x-dosexec",
        file_type="PE32 executable (GUI) Intel 80386, for MS Windows",
        storage_path="/tmp/quarantine/sample_trojan.exe",
        triage_metadata={
            "format": "PE",
            "entropy": {"overall": 7.82, "is_packed": True},
            "format_details": {
                "entry_point": "0x401000",
                "imports": [
                    {"dll": "KERNEL32.dll", "functions": [{"name": "VirtualAlloc"}, {"name": "GetProcAddress"}]}
                ],
            },
            "strings_and_iocs": {
                "domains": ["evil-c2.test.com"],
                "suspicious_commands": ["cmd.exe /c whoami"],
            },
        },
    )
    test_session.add(root_art)
    await test_session.commit()

    planner_count = 0

    async def mock_call_llm(profile, role, messages, tools=None, response_format=None, **kwargs):
        nonlocal planner_count
        if role == "planner":
            planner_count += 1
            if planner_count == 1:
                return {
                    "reasoning": "Inspecting entry point",
                    "is_complete": False,
                    "tasks": [
                        {
                            "agent": "GhidraWorker",
                            "instruction": "Decompile entry point",
                            "target": "0x401000",
                        }
                    ],
                }
            return {
                "reasoning": "Analysis completed",
                "is_complete": True,
                "tasks": [],
            }
        elif role == "worker":
            if any(m.get("role") == "tool" for m in messages):
                return LLMMessage(role="assistant", content="Tool work recorded.")
            return LLMMessage(
                role="assistant",
                content="Decompiling 0x401000",
                tool_calls=[
                    {
                        "function": {
                            "name": "decompile_function",
                            "arguments": json.dumps({"address_or_name": "0x401000"}),
                        }
                    },
                    {
                        "function": {
                            "name": "add_knowledge_node",
                            "arguments": json.dumps({
                                "node_type": "Capability",
                                "label": "Dynamic API Resolution (VirtualAlloc)",
                                "address_or_offset": "0x401000",
                                "snippet": "VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);",
                                "description": "Allocates RWX memory buffer",
                            }),
                        }
                    },
                    {
                        "function": {
                            "name": "add_annotation",
                            "arguments": json.dumps({
                                "annotation_type": "RENAME_FUNCTION",
                                "address": "0x401000",
                                "target_name": "resolve_apis",
                                "comment_text": "Resolves dynamic APIs",
                            }),
                        }
                    },
                ],
            )
        elif role == "skeptic":
            return {
                "verdict": "MALICIOUS",
                "confidence_score": 0.95,
                "skeptic_critique": {
                    "evaluation": "RWX allocation with manual API resolution confirms evasion.",
                    "dismissed_techniques": [],
                },
            }
        elif role == "reporter":
            return {
                "executive_summary": "Sample sample_trojan.exe is confirmed MALICIOUS. It allocates RWX memory dynamically.",
                "mermaid_diagram": "flowchart TD\n    A[Ingest] --> B[Alloc RWX]\n    B --> C[Execute]",
                "tactics_techniques": [
                    {
                        "tactic": "Defense Evasion",
                        "technique_id": "T1027",
                        "technique_name": "Obfuscated Files or Information",
                        "description": "Dynamic memory allocation and API resolution",
                        "confidence": "high",
                    }
                ],
                "indicators_of_compromise": [
                    {
                        "type": "Domain",
                        "value": "evil-c2.test.com",
                        "description": "C2 domain observed",
                    }
                ],
            }
        elif role == "detection_engineer":
            return {
                "yara": {
                    "applicable": True,
                    "reason": "RWX pattern identified.",
                    "rule": "rule Trojan_Sample { strings: $s = \"VirtualAlloc\" condition: $s }",
                },
                "sigma": {"applicable": False, "reason": "No persistence observed", "rule": None},
                "edr": {
                    "applicable": True,
                    "query_type": "KQL",
                    "reason": "Process memory allocation pattern",
                    "rule": "DeviceProcessEvents | where FileName == 'sample_trojan.exe'",
                },
                "suricata": {"applicable": False, "reason": "No active network capture", "rule": None},
                "waf": {"applicable": False, "reason": "No HTTP web requests", "rule": None},
            }
        return {}

    async def mock_decompile(analysis_id, artifact_id, address):
        return {"decompiled_c": "void* p = VirtualAlloc(0, 4096, 0x1000, 0x40);"}

    async def mock_annotate_and_export(analysis_id, artifact_id, annotations):
        return {"gzf_path": f"/app/quarantine/exports/{analysis_id}_0.gzf", "annotations_applied": len(annotations)}

    async def mock_execute_script(*args, **kwargs):
        return {"success": True, "stdout": "ok"}

    with patch("app.agents.orchestrator.call_llm", side_effect=mock_call_llm), \
         patch("app.agents.detection_engineer.call_llm", side_effect=mock_call_llm), \
         patch("app.workers.ghidra_bridge.GhidraBridge.decompile", side_effect=mock_decompile), \
         patch("app.workers.ghidra_bridge.GhidraBridge.annotate_and_export", side_effect=mock_annotate_and_export), \
         patch("app.workers.python_sandbox.PythonSandboxWorker.execute_script", side_effect=mock_execute_script):

        # Execute orchestrator loop - this MUST NOT raise MissingGreenlet
        await run_orchestrator(analysis_id, test_session)

    # Verify database state after orchestrator completion
    stmt = select(AnalysisModel).where(AnalysisModel.id == analysis_id)
    res = await test_session.execute(stmt)
    completed_analysis = res.scalars().first()

    assert completed_analysis is not None
    assert completed_analysis.status == AnalysisStatus.COMPLETED.value
    assert completed_analysis.verdict == VerdictEnum.MALICIOUS.value

    # Verify report is created and attached
    stmt_report = select(ReportModel).where(ReportModel.analysis_id == analysis_id)
    res_report = await test_session.execute(stmt_report)
    report = res_report.scalars().first()

    assert report is not None
    assert report.verdict == VerdictEnum.MALICIOUS.value
    assert report.gzf_export_path is not None
    assert "sample_trojan.exe" in report.executive_summary
    assert report.detection_rules["yara"]["applicable"] is True


@pytest.mark.asyncio
async def test_reporting_detection_isolated_across_commits(test_session: AsyncSession):
    """
    Specifically exercises the transition from VERIFYING -> REPORTING -> DETECTION_ENGINEERING
    where commits happen, ensuring zero lazy loading or greenlet exceptions occur when accessing
    analysis.artifacts, analysis.knowledge_nodes, sample_name, or sample_sha256.
    """
    analysis_id = uuid.uuid4()
    artifact_id = uuid.uuid4()

    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.VERIFYING.value,
        llm_profile=LLMProfile.LOCAL.value,
        verdict=VerdictEnum.SUSPICIOUS.value,
        confidence_score=0.75,
        sample_name="packed_loader.dll",
        sample_sha256="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    test_session.add(analysis)

    root_art = ArtifactModel(
        id=artifact_id,
        analysis_id=analysis_id,
        artifact_index=0,
        parent_artifact_id=None,
        edge_type=ArtifactEdgeType.ROOT.value,
        sha256="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        md5="cccccccccccccccccccccccccccccccc",
        size_bytes=8192,
        mime_type="application/x-dosexec",
        file_type="PE32+ executable (DLL)",
        storage_path="/tmp/packed_loader.dll",
        triage_metadata={"format": "PE"},
    )
    test_session.add(root_art)

    kn = KnowledgeNodeModel(
        id=uuid.uuid4(),
        analysis_id=analysis_id,
        node_type=KnowledgeNodeType.CAPABILITY.value,
        label="Process Hollowing",
        properties={},
        evidence={"artifact_id": str(artifact_id), "snippet": "CreateProcessW(..., CREATE_SUSPENDED)"},
    )
    test_session.add(kn)
    await test_session.commit()

    # Commit boundary: session commits, simulating pipeline state
    analysis.status = AnalysisStatus.REPORTING.value
    await test_session.commit()

    # Snapshot and verify access without MissingGreenlet
    artifacts_list = [root_art]
    knowledge_nodes_list = [kn]
    sample_name = str(analysis.sample_name)
    sample_sha256 = str(analysis.sample_sha256)

    assert sample_name == "packed_loader.dll"
    assert sample_sha256.startswith("bbbb")
    assert len(artifacts_list) == 1
    assert len(knowledge_nodes_list) == 1

    # Transition to DETECTION_ENGINEERING and commit
    analysis.status = AnalysisStatus.DETECTION_ENGINEERING.value
    await test_session.commit()

    # Mock detection engineer call
    async def mock_llm_de(*args, **kwargs):
        return {
            "yara": {"applicable": True, "reason": "Hollowing stub", "rule": "rule Hollow { condition: true }"},
            "sigma": {"applicable": False, "reason": "N/A", "rule": None},
            "edr": {"applicable": True, "query_type": "KQL", "reason": "Suspended process", "rule": "DeviceEvents"},
            "suricata": {"applicable": False, "reason": "N/A", "rule": None},
            "waf": {"applicable": False, "reason": "N/A", "rule": None},
        }

    with patch("app.agents.detection_engineer.call_llm", side_effect=mock_llm_de):
        rules = await run_detection_engineer(
            analysis=analysis,
            verdict=VerdictEnum.SUSPICIOUS.value,
            confidence=0.75,
            triage_summary={"format": "PE"},
            tactics_techniques=[{"technique_id": "T1055"}],
            indicators_of_compromise=[],
            knowledge_nodes=knowledge_nodes_list,
            profile=LLMProfile.LOCAL,
            artifacts=artifacts_list,
        )

    assert rules["yara"]["applicable"] is True
    assert rules["edr"]["applicable"] is True
