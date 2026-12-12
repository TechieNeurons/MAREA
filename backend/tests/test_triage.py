"""
Automated Unit and Integration Tests for Phase 2: Deterministic Triage Pipeline.
Validates Shannon entropy, PE/ELF parsing, YARA signature matching,
Office/PDF inspection, child artifact carving, and Knowledge Graph hydration.
"""

import io
import os
import struct
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.routes import build_artifact_tree
from app.db.database import get_db
from app.db.models import (
    AnalysisStatus,
    ArtifactEdgeType,
    EvidenceAnchor,
    KnowledgeNodeType,
    VerdictEnum,
)
from app.db.orm import AnalysisModel, ArtifactModel, Base, KnowledgeNodeModel
from app.main import app
from app.services.quarantine import quarantine_service
from app.triage.doc_analyzer import DocumentAnalyzer
from app.triage.elf_analyzer import ELFAnalyzer
from app.triage.entropy import calculate_entropy, sliding_window_entropy
from app.triage.pe_analyzer import PEAnalyzer
from app.triage.pipeline import TriagePipeline, route_file_format
from app.triage.signatures import signature_engine


def build_synthetic_pe(extra_payload: bytes = b"") -> bytes:
    """Constructs a valid, minimal 32-bit PE binary with .text and .rsrc sections."""
    dos_header = bytearray(b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40))
    pe_sig = b"PE\x00\x00"
    coff_header = struct.pack("<HHIIIHH", 0x014C, 2, 0x60000000, 0, 0, 224, 0x0102)

    opt_standard = struct.pack(
        "<HBBIIIIII",
        0x010B, 1, 0, 0x200, 0x200, 0, 0x1000, 0x1000, 0x2000
    )
    opt_windows = struct.pack(
        "<IIIHHHHHHIIIIHHIIIIII",
        0x00400000, 0x1000, 0x200, 4, 0, 0, 0, 4, 0, 0, 0x3000, 0x200,
        0, 2, 0x8140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16
    )
    data_dirs = bytearray(128)
    optional_header = opt_standard + opt_windows + bytes(data_dirs)

    sec1 = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020
    )
    raw_sec2_size = max(0x400, len(extra_payload))
    sec2 = struct.pack(
        "<8sIIIIIIHHI",
        b".rsrc\x00\x00\x00",
        0x400, 0x2000, raw_sec2_size, 0x400, 0, 0, 0, 0, 0x40000040
    )

    headers = dos_header + pe_sig + coff_header + optional_header + sec1 + sec2
    if len(headers) < 0x200:
        headers += b"\x00" * (0x200 - len(headers))

    sec1_data = b"\x90" * 0x200
    sec2_data = extra_payload if extra_payload else b"\x00" * 0x400
    if len(sec2_data) < raw_sec2_size:
        sec2_data += b"\x00" * (raw_sec2_size - len(sec2_data))

    return bytes(headers + sec1_data + sec2_data)


def build_synthetic_elf() -> bytes:
    """Constructs a valid minimal 64-bit ELF binary with 1 PT_LOAD segment."""
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0
    )
    prog_header = struct.pack(
        "<IIQQQQQQ",
        1, 7, 0, 0x400000, 0x400000, 128, 128, 0x1000
    )
    return header + prog_header + b"\x90" * 64


# ==============================================================================
# 1. Entropy Calculator Unit Tests
# ==============================================================================

def test_entropy_low_vs_high():
    """Verify Shannon entropy calculations for uniform, plain text, and random buffers."""
    empty_entropy = calculate_entropy(b"")
    assert empty_entropy == 0.0

    uniform_data = b"A" * 1024
    uniform_entropy = calculate_entropy(uniform_data)
    assert uniform_entropy == 0.0

    low_entropy_text = b"This is a standard low entropy English sentence repeating for test." * 20
    text_entropy = calculate_entropy(low_entropy_text)
    assert text_entropy < 4.5, f"Expected < 4.5, got {text_entropy}"

    high_entropy_bytes = os.urandom(4096)
    high_entropy = calculate_entropy(high_entropy_bytes)
    assert high_entropy >= 7.8, f"Expected >= 7.8, got {high_entropy}"


def test_sliding_window_entropy():
    """Verify sliding window detects embedded high-entropy blocks."""
    low_prefix = b"\x00" * 2048
    high_block = os.urandom(2048)
    low_suffix = b"\x00" * 2048
    mixed = low_prefix + high_block + low_suffix

    res = sliding_window_entropy(mixed, window_size=1024, step=512, high_threshold=7.0)
    assert res["samples_count"] > 1
    assert res["high_entropy_regions_count"] >= 1
    assert any(r["offset"] >= 1536 for r in res["high_entropy_regions"])


# ==============================================================================
# 2. PE Analyzer Unit Tests
# ==============================================================================

def test_pe_analyzer_synthetic_parsing():
    """Verify headers, sections, and characteristics parsing from synthetic PE."""
    pe_bytes = build_synthetic_pe()
    analyzer = PEAnalyzer(pe_bytes, filename="test_sample.exe")
    result = analyzer.analyze()

    assert result["is_valid_pe"] is True
    assert result["headers"]["file_header"]["machine"] == "IMAGE_FILE_MACHINE_I386"
    assert result["headers"]["optional_header"]["magic"] == "PE32"
    assert len(result["sections"]) == 2
    assert result["sections"][0]["name"] == ".text"
    assert result["sections"][1]["name"] == ".rsrc"


def test_pe_analyzer_carving_embedded_payload():
    """Verify embedded MZ payload inside resource or overlay is flagged for extraction."""
    embedded_sub_pe = build_synthetic_pe()
    # Embed sub-PE in overlay of root PE
    root_pe = build_synthetic_pe() + embedded_sub_pe

    analyzer = PEAnalyzer(root_pe, filename="root_dropper.exe")
    result = analyzer.analyze()

    assert result["is_valid_pe"] is True
    assert result["overlay"]["has_overlay"] is True
    assert result["overlay"]["has_embedded_pe"] is True
    assert len(analyzer.extractable_children) >= 1
    extracted = analyzer.extractable_children[0]
    assert extracted["edge_type"] == "EXTRACTED_PE"
    assert extracted["data"].startswith(b"MZ")


def test_pe_analyzer_skips_icon_bitmap_carving():
    """Verify RT_ICON and RT_BITMAP resources with high entropy are not carved."""
    analyzer = PEAnalyzer(b"MZ\x00", filename="test.exe")
    # Simulate a fake pe with resource directory containing an icon
    class MockData:
        struct = type("Struct", (), {"OffsetToData": 0x1000, "Size": 512})()
    class MockLang:
        data = MockData()
    class MockId:
        id = 1
        name = None
        directory = type("Dir", (), {"entries": [MockLang()]})()
    class MockType:
        id = 3  # RT_ICON
        name = None
        directory = type("Dir", (), {"entries": [MockId()]})()
    class MockResDir:
        entries = [MockType()]
    class MockPE:
        DIRECTORY_ENTRY_RESOURCE = MockResDir()
        def get_data(self, rva, size):
            return os.urandom(512)  # High entropy random data

    mock_pe = MockPE()
    res_list = analyzer._parse_resources(mock_pe)
    assert len(res_list) == 1
    assert res_list[0]["type"] == "RT_ICON"
    assert res_list[0]["is_high_entropy"] is True
    # Crucial check: must NOT be added to extractable_children
    assert len(analyzer.extractable_children) == 0


# ==============================================================================
# 3. ELF Analyzer Unit Tests
# ==============================================================================

def test_elf_analyzer_synthetic_parsing():
    """Verify ELF header, segment types, and W+X flags."""
    elf_bytes = build_synthetic_elf()
    analyzer = ELFAnalyzer(elf_bytes, filename="test_elf.bin")
    result = analyzer.analyze()

    assert result["is_valid_elf"] is True
    assert result["header"]["class"] == "64-bit"
    assert result["header"]["endianness"] == "Little-endian"
    assert len(result["segments"]) >= 1
    # Segment 0 was crafted with PF_R | PF_W | PF_X
    assert result["segments"][0]["is_writable_and_executable"] is True
    assert len(result["heuristics"]["wx_segments"]) >= 1


# ==============================================================================
# 4. YARA Matching & Evidence Anchor Tests
# ==============================================================================

def test_yara_eicar_match():
    """Verify YARA engine matches EICAR test string with offset and snippet."""
    eicar_bytes = b"PreHeaderData---X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*---PostData"
    matches = signature_engine.match_yara(eicar_bytes)

    assert len(matches) >= 1
    eicar_match = next((m for m in matches if "EICAR" in m["rule_name"]), None)
    assert eicar_match is not None
    assert eicar_match["meta"]["severity"] == "HIGH"
    assert len(eicar_match["strings_matched"]) >= 1
    assert "EICAR" in eicar_match["strings_matched"][0]["matched_snippet"]
    assert eicar_match["strings_matched"][0]["offset"] == 16


def test_iocs_and_string_extraction():
    """Verify regex extraction of URLs, IPs, domains, and suspicious commands."""
    sample_text = (
        b"Connecting to http://malicious-c2.test/download.php\n"
        b"IP address: 198.51.100.42\n"
        b"Assembly Version: 4.0.0.0\n"
        b"Domain: update-service.xyz\n"
        b"powershell.exe -w hidden -EncodedCommand AAAAAA==\n"
    )
    extracted = signature_engine.extract_strings_and_iocs(sample_text)

    assert "http://malicious-c2.test/download.php" in extracted["urls"]
    assert "198.51.100.42" in extracted["ips"]
    assert "4.0.0.0" not in extracted["ips"]
    assert "update-service.xyz" in extracted["domains"]
    assert any("powershell" in cmd for cmd in extracted["suspicious_commands"])


# ==============================================================================
# 5. Document & PDF Analyzer Unit Tests
# ==============================================================================

def test_pdf_analyzer_suspicious_tags():
    """Verify PDF analyzer detects /OpenAction and /JavaScript tags."""
    synthetic_pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /OpenAction 2 0 R /JS (app.alert('malware');) >> endobj\n"
        b"2 0 obj << /Type /Action /S /JavaScript /JS (eval(unescape('%u9090'));) >> endobj\n"
        b"trailer << /Root 1 0 R >>\n"
        b"%%EOF\n"
    )
    doc_analyzer = DocumentAnalyzer(synthetic_pdf, filename="invoice.pdf")
    res = doc_analyzer.analyze()

    assert res["format"] == "PDF"
    assert res["suspicious_tags"]["/OpenAction"] >= 1
    assert res["suspicious_tags"]["/JavaScript"] >= 1 or res["suspicious_tags"]["/JS"] >= 1
    assert res["heuristics"]["is_suspicious"] is True


def test_ole_vba_child_macro_carving():
    """Verify document analyzer detects VBA macros and carves them as CONTAINS_MACRO child."""
    # When olevba is mocked to detect macros
    fake_doc_bytes = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 512
    doc_analyzer = DocumentAnalyzer(fake_doc_bytes, filename="resume.doc")

    # Mock VBA_Parser methods to simulate macro extraction
    with patch("app.triage.doc_analyzer.VBA_Parser") as mock_vba_parser_cls:
        mock_instance = mock_vba_parser_cls.return_value
        mock_instance.detect_vba_macros.return_value = True
        mock_instance.extract_macros.return_value = [
            ("resume.doc", "Macros/VBA/ThisDocument", "ThisDocument", "Sub AutoOpen()\nShell(\"calc.exe\")\nEnd Sub")
        ]
        mock_instance.analyze_macros.return_value = [
            ("AutoExec", "AutoOpen", "Runs when the Word document is opened"),
            ("Suspicious", "Shell", "May run an executable file or a system command"),
        ]

        res = doc_analyzer.analyze()

        assert res["format"] == "OFFICE_DOCUMENT"
        assert res["has_macros"] is True
        assert "AutoOpen" in res["auto_exec_triggers"]
        assert len(doc_analyzer.extractable_children) == 1
        child = doc_analyzer.extractable_children[0]
        assert child["edge_type"] == "CONTAINS_MACRO"
        assert b"AutoOpen" in child["data"]


# ==============================================================================
# 6. End-to-End Triage Pipeline Integration Tests
# ==============================================================================

@pytest_asyncio.fixture
async def triage_test_db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    TestSession = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with TestSession() as session:
        yield session

    await engine.dispose()


@pytest.fixture
def temp_quarantine():
    temp_dir = Path(tempfile.mkdtemp(prefix="marea_triage_test_"))
    original_dir = quarantine_service.storage_dir
    quarantine_service.storage_dir = temp_dir
    yield temp_dir
    quarantine_service.storage_dir = original_dir


@pytest.mark.asyncio
async def test_full_deterministic_triage_pipeline(triage_test_db, temp_quarantine):
    """
    Ingests synthetic PE with embedded overlay PE into DB, runs TriagePipeline,
    and verifies:
    1. Status transitions PENDING_TRIAGE -> READY_FOR_AGENTS.
    2. Root artifact gets triage_metadata.
    3. Child artifact (EXTRACTED_PE) is spawned and triaged.
    4. KnowledgeNodes are hydrated with EvidenceAnchors.
    """
    sub_pe = build_synthetic_pe()
    root_sample = build_synthetic_pe() + sub_pe

    # Quarantine root sample
    q_res = quarantine_service.quarantine_bytes(root_sample, original_filename="trojan_dropper.exe")

    # Create master Analysis
    analysis = AnalysisModel(
        status=AnalysisStatus.PENDING_TRIAGE.value,
        llm_profile="local",
        verdict=VerdictEnum.PENDING.value,
        sample_name="trojan_dropper.exe",
        sample_sha256=q_res.sha256,
    )
    triage_test_db.add(analysis)
    await triage_test_db.flush()

    # Create Root Artifact #0
    root_art = ArtifactModel(
        analysis_id=analysis.id,
        artifact_index=0,
        parent_artifact_id=None,
        edge_type="ROOT",
        sha256=q_res.sha256,
        md5=q_res.md5,
        size_bytes=q_res.size_bytes,
        mime_type=q_res.mime_type,
        file_type=q_res.file_type,
        storage_path=q_res.storage_path,
        metadata_json=q_res.metadata,
        triage_metadata={},
    )
    triage_test_db.add(root_art)
    await triage_test_db.commit()

    # Execute deterministic triage pipeline
    pipeline = TriagePipeline(db=triage_test_db)
    await pipeline.execute(analysis.id)

    # Refresh analysis state
    await triage_test_db.refresh(analysis)
    assert analysis.status == AnalysisStatus.READY_FOR_AGENTS.value

    # Verify artifacts in DB (root + carved overlay PE child)
    art_stmt = select(ArtifactModel).where(ArtifactModel.analysis_id == analysis.id).order_by(ArtifactModel.artifact_index)
    art_res = await triage_test_db.execute(art_stmt)
    artifacts = list(art_res.scalars().all())

    assert len(artifacts) >= 2, f"Expected at least root and child, got {len(artifacts)}"
    root = artifacts[0]
    child = artifacts[1]

    assert root.artifact_index == 0
    assert root.triage_metadata["format"] == "PE"
    assert root.triage_metadata["is_high_entropy"] is not None

    assert child.parent_artifact_id == root.id
    assert child.edge_type == ArtifactEdgeType.EXTRACTED_PE.value
    assert child.triage_metadata["format"] == "PE"

    # Verify KnowledgeNodes were populated with EvidenceAnchors
    kn_stmt = select(KnowledgeNodeModel).where(KnowledgeNodeModel.analysis_id == analysis.id)
    kn_res = await triage_test_db.execute(kn_stmt)
    nodes = list(kn_res.scalars().all())

    for node in nodes:
        assert node.evidence is not None
        assert "artifact_id" in node.evidence
        assert "address_or_offset" in node.evidence
        assert "snippet" in node.evidence


@pytest.mark.asyncio
async def test_get_triage_api_endpoint(temp_quarantine):
    """
    Test GET /api/v1/analyses/{analysis_id}/triage returns complete triage summary.
    """
    test_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    TestSession = async_sessionmaker(bind=test_engine, class_=AsyncSession, expire_on_commit=False)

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

    sample_content = build_synthetic_pe()
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Ingest sample
        files = {"file": ("trojan.exe", io.BytesIO(sample_content), "application/x-dosexec")}
        data = {"llm_profile": "claude"}
        post_resp = await client.post("/api/v1/analyses", files=files, data=data)
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        # Run triage pipeline synchronously for test
        async with TestSession() as session:
            pipeline = TriagePipeline(db=session)
            await pipeline.execute(uuid.UUID(analysis_id))

        # 2. Query triage endpoint
        triage_resp = await client.get(f"/api/v1/analyses/{analysis_id}/triage")
        assert triage_resp.status_code == 200, triage_resp.text
        triage_data = triage_resp.json()

        assert triage_data["analysis_id"] == analysis_id
        assert triage_data["status"] == "READY_FOR_AGENTS"
        assert triage_data["total_artifacts"] >= 1
        assert len(triage_data["artifacts"]) >= 1
        assert triage_data["artifacts"][0]["triage_metadata"]["format"] == "PE"

    app.dependency_overrides.clear()
    await test_engine.dispose()
