"""
Automated Unit and Integration Tests for Phase 4: Multi-Agent Orchestration Loop,
Real-Time SSE Streaming, and Structured Report Generation.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any, Dict, List
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents.llm_client import (
    LLMMessage,
    call_llm,
    get_model_for_profile_and_role,
    repair_and_parse_json,
)
from app.agents.orchestrator import run_orchestrator
from app.agents.sse import sse_manager
from app.db.database import get_db
from app.db.models import (
    AnalysisStatus,
    AnnotationStatus,
    ArtifactEdgeType,
    GhidraAnnotationType,
    KnowledgeNodeType,
    LLMProfile,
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
from app.services.task_runner import task_runner


@pytest_asyncio.fixture
async def test_session():
    """Sets up an in-memory SQLite database and overrides dependencies."""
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

    async with TestSession() as session:
        yield session

    app.dependency_overrides.clear()
    task_runner.session_maker = None
    await test_engine.dispose()


@pytest.mark.asyncio
async def test_sse_manager_lifecycle():
    """Tests SSE subscription, broadcasting, and clean channel removal."""
    test_id = str(uuid.uuid4())
    queue = sse_manager.add_listener(test_id)

    # Broadcast event
    await sse_manager.publish(test_id, "agent_step", {"agent": "Planner", "action": "Analyzing"})

    # Validate received event formatting
    event_raw = await asyncio.wait_for(queue.get(), timeout=2.0)
    assert "event: agent_step\n" in event_raw
    assert '"agent": "Planner"' in event_raw
    assert '"action": "Analyzing"' in event_raw

    # Remove listener
    sse_manager.remove_listener(test_id, queue)
    assert test_id not in sse_manager.listeners


def test_model_router_aliases():
    """Verifies that model routing maps to the aliases defined in infra/litellm/config.yaml."""
    assert get_model_for_profile_and_role("local", "planner") == "marea-local"
    assert get_model_for_profile_and_role("local", "worker") == "marea-local-fast"
    assert get_model_for_profile_and_role("claude", "planner") == "marea-claude"
    assert get_model_for_profile_and_role("claude", "worker") == "marea-claude-fast"
    assert get_model_for_profile_and_role("gemini", "planner") == "marea-gemini-pro"
    assert get_model_for_profile_and_role("gemini", "worker") == "marea-gemini"


def test_repair_and_parse_json():
    """Verifies that markdown fences, leading/trailing chatter, and trailing commas are repaired."""
    # 1. Clean JSON with markdown fences
    fenced = "```json\n{\"key\": \"value\", \"count\": 42}\n```"
    parsed = repair_and_parse_json(fenced)
    assert parsed == {"key": "value", "count": 42}

    # 2. Conversational text surrounding JSON
    chatter = "Here is your requested output:\n{\"verdict\": \"MALICIOUS\", \"confidence_score\": 0.9}\nHope this helps!"
    parsed = repair_and_parse_json(chatter)
    assert parsed["verdict"] == "MALICIOUS"
    assert parsed["confidence_score"] == 0.9

    # 3. Trailing commas
    trailing_comma = "{\"items\": [1, 2, 3, ], \"status\": \"ok\", }"
    parsed = repair_and_parse_json(trailing_comma)
    assert parsed["items"] == [1, 2, 3]
    assert parsed["status"] == "ok"


@pytest.mark.asyncio
async def test_full_multi_agent_orchestration_loop(test_session: AsyncSession):
    """
    Simulates a complete multi-agent reasoning scenario:
    1. Planner detects encrypted string and tasks TransformWorker.
    2. TransformWorker runs Python script in sandbox to decode 'kernel32.dll'.
    3. Planner tasks GhidraWorker to decompile & record KnowledgeNode and GhidraAnnotation.
    4. Skeptic reviews findings against benign patterns and delivers MALICIOUS verdict.
    5. GhidraBridge applies annotations & exports .gzf archive.
    6. Reporter synthesizes final report with Mermaid diagram and IOC table.
    """
    analysis_id = uuid.uuid4()
    artifact_id = uuid.uuid4()

    # Create Analysis in READY_FOR_AGENTS state
    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.READY_FOR_AGENTS.value,
        llm_profile=LLMProfile.LOCAL.value,
        verdict=VerdictEnum.PENDING.value,
        sample_name="trojan_dropper.exe",
        sample_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    )
    test_session.add(analysis)

    # Create Root Artifact
    root_art = ArtifactModel(
        id=artifact_id,
        analysis_id=analysis_id,
        artifact_index=0,
        parent_artifact_id=None,
        edge_type=ArtifactEdgeType.ROOT.value,
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        md5="d41d8cd98f00b204e9800998ecf8427e",
        size_bytes=10240,
        mime_type="application/x-dosexec",
        file_type="PE32 executable",
        storage_path="/tmp/test_sample.exe",
        triage_metadata={
            "entropy": {"overall": 7.42},
            "yara_matches": ["Suspicious_Packed_String"],
        },
    )
    test_session.add(root_art)
    await test_session.commit()

    # Track planner call counts
    planner_calls = 0

    async def mock_call_llm(profile, role, messages, tools=None, response_format=None, **kwargs):
        nonlocal planner_calls

        if role == "planner":
            planner_calls += 1
            if planner_calls == 1:
                return {
                    "reasoning": "Detected XOR-encoded string blob at offset 0x1000. Tasking TransformWorker to decode.",
                    "is_complete": False,
                    "tasks": [
                        {
                            "agent": "TransformWorker",
                            "instruction": "Decode XOR 0x5A encoded blob",
                            "target": "0x1000",
                        }
                    ],
                }
            elif planner_calls == 2:
                return {
                    "reasoning": "Decoded payload contains 'kernel32.dll'. Tasking GhidraWorker to inspect loader function at 0x00401200.",
                    "is_complete": False,
                    "tasks": [
                        {
                            "agent": "GhidraWorker",
                            "instruction": "Decompile loader function and identify resolved APIs",
                            "target": "0x00401200",
                        }
                    ],
                }
            else:
                return {
                    "reasoning": "Sufficient evidence collected. Confirmed dynamic API resolution of VirtualAlloc.",
                    "is_complete": True,
                    "tasks": [],
                }

        elif role == "worker":
            # GhidraWorker or TransformWorker tool calls
            system_prompt = messages[0]["content"] if messages else ""
            if "TransformWorker" in system_prompt or "Static Deobfuscation" in system_prompt:
                return LLMMessage(
                    role="assistant",
                    content="Executing Python script to deobfuscate XOR blob.",
                    tool_calls=[
                        {
                            "function": {
                                "name": "execute_python_script",
                                "arguments": json.dumps({
                                    "script_code": "with open('/in/slice.bin', 'rb') as f: data = f.read()\nwith open('/out/decoded.bin', 'wb') as f: f.write(bytes([b ^ 0x5A for b in data]))",
                                    "offset": 0,
                                }),
                            }
                        }
                    ],
                )
            else:
                # GhidraWorker: if tool results are already fed back, finish task
                if any(m.get("role") == "tool" for m in messages):
                    return LLMMessage(
                        role="assistant",
                        content="Finished decompilation and anchored findings in Knowledge Graph.",
                    )
                return LLMMessage(
                    role="assistant",
                    content="Decompiling 0x00401200 and anchoring dynamic API resolution.",
                    tool_calls=[
                        {
                            "function": {
                                "name": "decompile_function",
                                "arguments": json.dumps({"address_or_name": "0x00401200"}),
                            }
                        },
                        {
                            "function": {
                                "name": "add_knowledge_node",
                                "arguments": json.dumps({
                                    "node_type": "Capability",
                                    "label": "Dynamic API Resolution (VirtualAlloc)",
                                    "address_or_offset": "0x00401200",
                                    "snippet": "pVirtualAlloc = GetProcAddress(hKernel32, 'VirtualAlloc');",
                                    "description": "Resolves VirtualAlloc dynamically to evade static import analysis",
                                }),
                            }
                        },
                        {
                            "function": {
                                "name": "add_annotation",
                                "arguments": json.dumps({
                                    "annotation_type": "RENAME_FUNCTION",
                                    "address": "0x00401200",
                                    "target_name": "resolve_dynamic_apis",
                                    "comment_text": "Resolves VirtualAlloc dynamically",
                                }),
                            }
                        },
                    ],
                )

        elif role == "skeptic":
            return {
                "verdict": "MALICIOUS",
                "confidence_score": 0.96,
                "skeptic_critique": {
                    "evaluation": "Dynamic resolution of VirtualAlloc combined with XOR obfuscation indicates intentional defense evasion.",
                    "benign_hypotheses_tested": [
                        "Evaluated if XOR is compiler packing stub (rejected due to direct API resolution)"
                    ],
                    "false_positive_risk": "low",
                },
            }

        elif role == "reporter":
            return {
                "executive_summary": "Analysis confirms trojan_dropper.exe is MALICIOUS. It employs XOR obfuscation to hide kernel32.dll and dynamically resolves VirtualAlloc.",
                "mermaid_diagram": (
                    "flowchart TD\n"
                    "    A[Sample Ingestion] --> B[XOR Deobfuscation]\n"
                    "    B --> C[Resolve VirtualAlloc]\n"
                    "    C --> D[Execute Hostile Payload]"
                ),
                "tactics_techniques": [
                    {
                        "tactic": "Defense Evasion",
                        "technique_id": "T1027",
                        "technique_name": "Obfuscated Files or Information",
                        "description": "Uses XOR 0x5A encoding to conceal API names",
                    }
                ],
                "indicators_of_compromise": [
                    {
                        "type": "SHA256",
                        "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        "description": "Main malicious dropper executable",
                    }
                ],
            }

        if role == "detection_engineer":
            return {
                "yara": {
                    "applicable": True,
                    "reason": "Distinctive XOR string decryption pattern identified.",
                    "rule": "rule Trojan_Custom_Dropper { strings: $s = \"VirtualAlloc\" condition: $s }",
                },
                "sigma": {
                    "applicable": False,
                    "reason": "No host persistence or service installation behaviors observed.",
                    "rule": None,
                },
                "edr": {
                    "applicable": True,
                    "query_type": "KQL",
                    "reason": "Process injection sequence via VirtualAlloc.",
                    "rule": "DeviceProcessEvents | where FileName == 'trojan_dropper.exe'",
                },
                "suricata": {
                    "applicable": False,
                    "reason": "No concrete network indicators extracted during static analysis",
                    "rule": None,
                },
                "waf": {
                    "applicable": False,
                    "reason": "No concrete network indicators extracted during static analysis",
                    "rule": None,
                },
            }

        return {}

    # Mock GhidraBridge and PythonSandboxWorker
    async def mock_decompile(analysis_id, artifact_id, address):
        return {"decompiled_c": "void resolve_dynamic_apis() { GetProcAddress(hKernel32, 'VirtualAlloc'); }"}

    async def mock_annotate_and_export(analysis_id, artifact_id, annotations):
        return {"gzf_path": f"/app/quarantine/exports/{analysis_id}_0.gzf", "annotations_applied": len(annotations)}

    async def mock_execute_script(analysis_id, artifact_id, script_code, offset=0, length=None):
        return {
            "success": True,
            "stdout": "Decoded 128 bytes: kernel32.dll found",
            "spawned_artifact_id": uuid.uuid4(),
        }

    with patch("app.agents.orchestrator.call_llm", side_effect=mock_call_llm), \
         patch("app.agents.detection_engineer.call_llm", side_effect=mock_call_llm), \
         patch("app.workers.ghidra_bridge.GhidraBridge.decompile", side_effect=mock_decompile), \
         patch("app.workers.ghidra_bridge.GhidraBridge.annotate_and_export", side_effect=mock_annotate_and_export), \
         patch("app.workers.python_sandbox.PythonSandboxWorker.execute_script", side_effect=mock_execute_script):

        # Execute orchestrator loop
        await run_orchestrator(analysis_id, test_session)

    # Verify final Analysis database state
    await test_session.refresh(analysis, ["knowledge_nodes", "ghidra_annotations", "report"])

    assert analysis.status == AnalysisStatus.COMPLETED.value
    assert analysis.verdict == VerdictEnum.MALICIOUS.value
    assert float(analysis.confidence_score) == 0.96

    # Verify KnowledgeNodes were anchored with EvidenceAnchor
    assert len(analysis.knowledge_nodes) >= 2
    cap_node = next((n for n in analysis.knowledge_nodes if n.node_type == KnowledgeNodeType.CAPABILITY.value), None)
    assert cap_node is not None
    assert cap_node.label == "Dynamic API Resolution (VirtualAlloc)"
    assert cap_node.evidence["artifact_id"] == str(artifact_id)
    assert cap_node.evidence["address_or_offset"] == "0x00401200"
    assert "VirtualAlloc" in cap_node.evidence["snippet"]

    crypto_node = next((n for n in analysis.knowledge_nodes if n.node_type == KnowledgeNodeType.CRYPTO_ROUTINE.value), None)
    assert crypto_node is not None

    # Verify GhidraAnnotation status
    assert len(analysis.ghidra_annotations) >= 1
    ann = analysis.ghidra_annotations[0]
    assert ann.annotation_type == GhidraAnnotationType.RENAME_FUNCTION.value
    assert ann.status == AnnotationStatus.APPLIED.value

    # Verify final technical Report record
    assert analysis.report is not None
    assert "trojan_dropper.exe is MALICIOUS" in analysis.report.executive_summary
    assert "flowchart TD" in analysis.report.knowledge_graph_snapshot["mermaid_diagram"]
    assert len(analysis.report.tactics_techniques) >= 1
    assert len(analysis.report.indicators_of_compromise) >= 1
    assert analysis.report.gzf_export_path is not None
    assert analysis.report.detection_rules is not None
    assert "yara" in analysis.report.detection_rules
    assert analysis.report.detection_rules["yara"]["applicable"] is True
    assert analysis.report.detection_rules["suricata"]["applicable"] is False


@pytest.mark.asyncio
async def test_agent_api_routes(test_session: AsyncSession):
    """Tests the /run-agents, /stream, and /report REST endpoints."""
    analysis_id = uuid.uuid4()

    analysis = AnalysisModel(
        id=analysis_id,
        status=AnalysisStatus.READY_FOR_AGENTS.value,
        llm_profile=LLMProfile.LOCAL.value,
        verdict=VerdictEnum.PENDING.value,
        sample_name="sample_for_api.exe",
        sample_sha256="0" * 64,
    )
    test_session.add(analysis)
    await test_session.commit()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Trigger agent run
        with patch.object(task_runner, "run_agents_task", new_callable=AsyncMock) as mock_runner:
            res_run = await client.post(f"/api/v1/analyses/{analysis_id}/run-agents")
            assert res_run.status_code == 200
            data_run = res_run.json()
            assert data_run["message"] == "Agent orchestration started"

        # 2. Trigger on already running/invalid state should return 400
        analysis.status = AnalysisStatus.ANALYZING.value
        await test_session.commit()
        res_invalid = await client.post(f"/api/v1/analyses/{analysis_id}/run-agents")
        assert res_invalid.status_code == 400

        # 3. Request report when not generated yet -> 404
        res_rep_404 = await client.get(f"/api/v1/analyses/{analysis_id}/report")
        assert res_rep_404.status_code == 404

        # 4. Create dummy report and fetch -> 200
        report = ReportModel(
            analysis_id=analysis_id,
            verdict="MALICIOUS",
            confidence_score=0.98,
            summary="Test summary",
            executive_summary="Test executive summary",
            tactics_techniques=[],
            indicators_of_compromise=[],
            skeptic_critique={},
            artifact_graph_snapshot={},
            knowledge_graph_snapshot={},
        )
        test_session.add(report)
        await test_session.commit()

        res_rep_200 = await client.get(f"/api/v1/analyses/{analysis_id}/report")
        assert res_rep_200.status_code == 200
        rep_data = res_rep_200.json()
        assert rep_data["verdict"] == "MALICIOUS"
        assert rep_data["confidence_score"] == 0.98
