"""
Comprehensive offline unit tests for MAREA V2 Phase 1:
- Conditional DetectionEngineer agent execution & verdict guarding
- Relevance-first applicability rules (Suricata/WAF network indicator checking)
- Real yara-python compilation and match validation against sample buffers
- 1-step automated LLM self-repair loop on YARA compilation/match failure
- Backward-compatible TacticTechniqueItem validation
- GET /api/v1/analyses/{id}/rules/yara and /rules/sigma endpoints
"""

import json
import tempfile
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
import yara
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.agents.detection_engineer import (
    get_skipped_detection_rules,
    has_concrete_network_indicators,
    run_detection_engineer,
    validate_yara_rule,
)
from app.db.database import get_db
from app.db.models import (
    AnalysisStatus,
    EvidenceAnchor,
    LLMProfile,
    ReportRead,
    TacticTechniqueItem,
    VerdictEnum,
)
from app.db.orm import AnalysisModel, ArtifactModel, Base, ReportModel
from app.main import app


class MockArtifact:
    def __init__(self, art_id: uuid.UUID, storage_path: str = "", data: bytes = b""):
        self.id = art_id
        self.storage_path = storage_path
        self.data = data


class MockAnalysis:
    def __init__(self, analysis_id: uuid.UUID, artifacts: list):
        self.id = analysis_id
        self.sample_name = "test_sample.exe"
        self.sample_sha256 = "a" * 64
        self.artifacts = artifacts
        self.knowledge_nodes = []


@pytest_asyncio.fixture
async def test_db_session():
    test_engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        echo=False,
    )
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=test_engine,
        class_=AsyncSession,
        expire_on_commit=False,
    )
    async with session_factory() as session:
        yield session

    await test_engine.dispose()


@pytest.mark.asyncio
async def test_detection_engineer_skipped_on_benign_and_indeterminate():
    """Verify DetectionEngineer skips LLM generation when verdict is BENIGN or OBFUSCATED_INDETERMINATE."""
    analysis_id = uuid.uuid4()
    mock_analysis = MockAnalysis(analysis_id, [])

    with patch("app.agents.detection_engineer.call_llm") as mock_call:
        # 1. Test BENIGN
        benign_rules = await run_detection_engineer(
            analysis=mock_analysis,
            verdict=VerdictEnum.BENIGN.value,
            confidence=0.98,
            triage_summary={},
            tactics_techniques=[],
            indicators_of_compromise=[],
            knowledge_nodes=[],
            profile=LLMProfile.LOCAL,
        )
        assert mock_call.call_count == 0
        assert benign_rules["yara"]["applicable"] is False
        assert benign_rules["sigma"]["applicable"] is False
        assert benign_rules["edr"]["applicable"] is False
        assert benign_rules["suricata"]["applicable"] is False
        assert benign_rules["waf"]["applicable"] is False
        assert "skipped" in benign_rules["yara"]["reason"].lower()

        # 2. Test OBFUSCATED_INDETERMINATE
        indet_rules = await run_detection_engineer(
            analysis=mock_analysis,
            verdict=VerdictEnum.OBFUSCATED_INDETERMINATE.value,
            confidence=0.50,
            triage_summary={},
            tactics_techniques=[],
            indicators_of_compromise=[],
            knowledge_nodes=[],
            profile=LLMProfile.LOCAL,
        )
        assert mock_call.call_count == 0
        assert indet_rules["yara"]["applicable"] is False
        assert indet_rules["suricata"]["applicable"] is False


def test_has_concrete_network_indicators():
    """Test detection of network IOCs across indicators, triage summary, and knowledge nodes."""
    # 1. No network indicators
    iocs_benign = [{"type": "SHA256", "value": "123456", "description": "hash"}]
    assert not has_concrete_network_indicators(iocs_benign, {}, [])

    # 2. Network indicator in IOC list
    iocs_with_url = [{"type": "C2_URL", "value": "http://evil-c2.com/gate.php", "description": "beacon"}]
    assert has_concrete_network_indicators(iocs_with_url, {}, [])

    # 3. Network indicator in triage metadata
    triage_with_ip = {"iocs": {"c2_ips": ["198.51.100.25"]}}
    assert has_concrete_network_indicators([], triage_with_ip, [])


@pytest.mark.asyncio
async def test_conditional_applicability_no_network_iocs_enforced():
    """Verify that Suricata and WAF are forced to applicable: false when no network IOCs exist, even if LLM hallucinated them."""
    analysis_id = uuid.uuid4()
    mock_analysis = MockAnalysis(analysis_id, [])

    hallucinated_llm_response = {
        "yara": {
            "applicable": True,
            "reason": "Distinctive XOR routine",
            "rule": 'rule Test { strings: $a = "test" condition: $a }',
        },
        "sigma": {
            "applicable": False,
            "reason": "No host persistence",
            "rule": None,
        },
        "edr": {
            "applicable": False,
            "reason": "No injection",
            "rule": None,
        },
        "suricata": {
            "applicable": True,  # Hallucinated!
            "reason": "Hallucinated C2 rule",
            "rule": 'alert tcp any any -> any 80 (msg:"Hallucinated"; sid:10001;)',
        },
        "waf": {
            "applicable": True,  # Hallucinated!
            "reason": "Hallucinated SQLi rule",
            "rule": 'SecRule ARGS "@rx evil" "id:10002,deny"',
        },
    }

    with patch("app.agents.detection_engineer.call_llm", return_value=hallucinated_llm_response):
        rules = await run_detection_engineer(
            analysis=mock_analysis,
            verdict=VerdictEnum.MALICIOUS.value,
            confidence=0.95,
            triage_summary={},
            tactics_techniques=[],
            indicators_of_compromise=[],  # ZERO network IOCs
            knowledge_nodes=[],
            profile=LLMProfile.LOCAL,
        )

        # Suricata and WAF must be overridden to applicable: false
        assert rules["suricata"]["applicable"] is False
        assert rules["suricata"]["rule"] is None
        assert rules["suricata"]["reason"] == "No concrete network indicators extracted during static analysis"

        assert rules["waf"]["applicable"] is False
        assert rules["waf"]["rule"] is None
        assert rules["waf"]["reason"] == "No concrete network indicators extracted during static analysis"


def test_real_yara_python_compilation_and_matching():
    """Verify real yara-python compilation and match logic against sample buffers."""
    sample_payload = b"MZ\x90\x00\x03\x00\x00\x00MALWARE_SPECIAL_SIGNATURE_12345\x00\x00\x00"

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(sample_payload)
        tf_path = tf.name

    try:
        art_id = uuid.uuid4()
        artifact = MockArtifact(art_id=art_id, storage_path=tf_path)

        # 1. Valid matching rule
        valid_matching_rule = """
        rule Trojan_Special_Sig {
            strings:
                $sig = "MALWARE_SPECIAL_SIGNATURE_12345"
            condition:
                $sig
        }
        """
        validated, matched_arts, err = validate_yara_rule(valid_matching_rule, [artifact])
        assert validated is True
        assert str(art_id) in matched_arts
        assert err is None

        # 2. Valid rule but no match
        valid_non_matching_rule = """
        rule Trojan_Other_Sig {
            strings:
                $sig = "DEFINITELY_NOT_IN_PAYLOAD_9999"
            condition:
                $sig
        }
        """
        validated, matched_arts, err = validate_yara_rule(valid_non_matching_rule, [artifact])
        assert validated is False
        assert len(matched_arts) == 0
        assert "matched 0 artifacts" in err

        # 3. Syntax error
        syntax_error_rule = """
        rule Invalid_Syntax_Rule {
            strings:
                $broken = 
            condition:
                $broken
        }
        """
        validated, matched_arts, err = validate_yara_rule(syntax_error_rule, [artifact])
        assert validated is False
        assert "syntax error" in err.lower() or "error" in err.lower()

    finally:
        Path(tf_path).unlink(missing_ok=True)


@pytest.mark.asyncio
async def test_detection_engineer_yara_1step_self_repair_loop():
    """Verify that when initial YARA rule fails compilation or match, 1-step self-repair is executed."""
    sample_payload = b"MZ\x90\x00\x00HOSTILE_TROJAN_DROPPER_STRING_XYZ\x00\x00"
    art_id = uuid.uuid4()
    mock_artifact = MockArtifact(art_id=art_id, data=sample_payload)
    mock_analysis = MockAnalysis(uuid.uuid4(), [mock_artifact])

    initial_invalid_output = {
        "yara": {
            "applicable": True,
            "reason": "Detected custom dropper strings",
            "rule": "rule BrokenRule { strings: $s = condition: $s }",  # Syntax error!
        },
        "sigma": {"applicable": False, "reason": "None", "rule": None},
        "edr": {"applicable": False, "reason": "None", "rule": None},
        "suricata": {"applicable": False, "reason": "No network indicators", "rule": None},
        "waf": {"applicable": False, "reason": "No network indicators", "rule": None},
    }

    repaired_valid_output = {
        "yara": {
            "applicable": True,
            "reason": "Repaired YARA rule matching dropper string",
            "rule": 'rule RepairedTrojanRule { strings: $s = "HOSTILE_TROJAN_DROPPER_STRING_XYZ" condition: $s }',
        }
    }

    call_count = 0

    async def mock_call_llm(profile, role, messages, response_format=None, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return initial_invalid_output
        elif call_count == 2:
            return repaired_valid_output
        return {}

    with patch("app.agents.detection_engineer.call_llm", side_effect=mock_call_llm):
        rules = await run_detection_engineer(
            analysis=mock_analysis,
            verdict=VerdictEnum.MALICIOUS.value,
            confidence=0.90,
            triage_summary={},
            tactics_techniques=[],
            indicators_of_compromise=[],
            knowledge_nodes=[],
            profile=LLMProfile.LOCAL,
        )

        # Verified that 2 LLM calls were made (1 initial + 1 self-repair)
        assert call_count == 2
        assert rules["yara"]["applicable"] is True
        assert rules["yara"]["validated"] is True
        assert str(art_id) in rules["yara"]["matched_artifacts"]
        assert "RepairedTrojanRule" in rules["yara"]["rule"]


def test_tactic_technique_item_backward_compatibility():
    """Verify TacticTechniqueItem parses sub-techniques, confidence, anchors, and legacy dicts."""
    art_id = uuid.uuid4()

    # 1. Full enriched item with sub-technique and EvidenceAnchor
    full_item = TacticTechniqueItem(
        tactic="Defense Evasion",
        technique_id="T1055.012",
        technique_name="Process Hollowing",
        description="Overwrites target process address space",
        confidence="high",
        evidence_anchor=EvidenceAnchor(
            artifact_id=art_id,
            address_or_offset="0x00401050",
            snippet="VirtualAllocEx(hProcess, ...)",
            description="Process injection loop",
        ),
    )
    assert full_item.technique_id == "T1055.012"
    assert full_item.confidence == "high"
    assert full_item.evidence_anchor.artifact_id == art_id

    # 2. Legacy minimal dict without confidence or evidence anchor
    legacy_data = {
        "tactic": "Execution",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "description": "Executes cmd.exe",
    }
    legacy_item = TacticTechniqueItem.model_validate(legacy_data)
    assert legacy_item.tactic == "Execution"
    assert legacy_item.technique_id == "T1059"
    assert legacy_item.confidence == "medium"  # Sensible default
    assert legacy_item.evidence_anchor is None

    # 3. Empty dictionary
    empty_item = TacticTechniqueItem.model_validate({})
    assert empty_item.tactic == "Execution"
    assert empty_item.technique_id == "T1059"
    assert empty_item.confidence == "medium"
    assert empty_item.evidence_anchor is None

    # 4. ReportRead deserialization containing detection_rules and tactics
    report_dict = {
        "id": uuid.uuid4(),
        "analysis_id": uuid.uuid4(),
        "verdict": VerdictEnum.MALICIOUS,
        "confidence_score": 0.95,
        "summary": "Summary",
        "executive_summary": "Executive summary text",
        "tactics_techniques": [legacy_data],
        "indicators_of_compromise": [],
        "detection_rules": {
            "yara": {"applicable": True, "rule": "rule X { condition: true }", "validated": True}
        },
        "skeptic_critique": {},
        "artifact_graph_snapshot": {},
        "knowledge_graph_snapshot": {},
        "created_at": "2026-03-30T12:00:00Z",
    }
    report_read = ReportRead.model_validate(report_dict)
    assert len(report_read.tactics_techniques) == 1
    assert report_read.tactics_techniques[0].technique_id == "T1059"
    assert report_read.detection_rules["yara"]["applicable"] is True


@pytest.mark.asyncio
async def test_download_rules_endpoints(test_db_session: AsyncSession):
    """Verify GET /api/v1/analyses/{id}/rules/yara and /rules/sigma endpoints."""
    app.dependency_overrides[get_db] = lambda: test_db_session

    try:
        analysis_id = uuid.uuid4()
        sample_sha256 = "1234567890abcdef" * 4

        analysis = AnalysisModel(
            id=analysis_id,
            status=AnalysisStatus.COMPLETED.value,
            llm_profile=LLMProfile.LOCAL.value,
            verdict=VerdictEnum.MALICIOUS.value,
            sample_name="trojan.exe",
            sample_sha256=sample_sha256,
        )
        test_db_session.add(analysis)

        yara_content = 'rule Trojan_Sample {\n  strings:\n    $a = "test"\n  condition:\n    $a\n}'
        sigma_content = 'title: Trojan Sample Execution\nlogsource:\n  category: process_creation\ncondition: selection'

        report = ReportModel(
            id=uuid.uuid4(),
            analysis_id=analysis_id,
            verdict=VerdictEnum.MALICIOUS.value,
            confidence_score=0.95,
            summary="Test summary",
            executive_summary="Test executive summary",
            tactics_techniques=[],
            indicators_of_compromise=[],
            detection_rules={
                "yara": {
                    "applicable": True,
                    "rule": yara_content,
                    "validated": True,
                },
                "sigma": {
                    "applicable": True,
                    "rule": sigma_content,
                },
            },
            skeptic_critique={},
            artifact_graph_snapshot={},
            knowledge_graph_snapshot={},
        )
        test_db_session.add(report)
        await test_db_session.commit()

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Download YARA rule
            res_yara = await client.get(f"/api/v1/analyses/{analysis_id}/rules/yara")
            assert res_yara.status_code == 200
            assert "text/plain" in res_yara.headers["content-type"]
            assert f'filename="MAREA_{sample_sha256[:8]}.yar"' in res_yara.headers["content-disposition"]
            assert "rule Trojan_Sample" in res_yara.text

            # 2. Download Sigma rule
            res_sigma = await client.get(f"/api/v1/analyses/{analysis_id}/rules/sigma")
            assert res_sigma.status_code == 200
            assert "text/yaml" in res_sigma.headers["content-type"]
            assert f'filename="MAREA_{sample_sha256[:8]}.yml"' in res_sigma.headers["content-disposition"]
            assert "title: Trojan Sample Execution" in res_sigma.text

            # 3. 404 on nonexistent analysis
            nonexistent_id = uuid.uuid4()
            res_404 = await client.get(f"/api/v1/analyses/{nonexistent_id}/rules/yara")
            assert res_404.status_code == 404

            # 4. 404 when rule is not applicable
            report.detection_rules["yara"]["applicable"] = False
            await test_db_session.commit()
            res_na = await client.get(f"/api/v1/analyses/{analysis_id}/rules/yara")
            assert res_na.status_code == 404
            assert "not applicable" in res_na.json()["detail"].lower()

    finally:
        app.dependency_overrides.clear()
