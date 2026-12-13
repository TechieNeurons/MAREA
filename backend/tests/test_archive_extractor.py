"""
Unit and Integration Tests for Password-Protected ZIP Archive Support in MAREA.
Validates safe extraction (AES-256, ZipCrypto, unencrypted), Zip-Slip traversal rejection,
resource limits, and deterministic triage hydration with child artifact carving.
"""

import io
import shutil
import tempfile
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
import pyzipper
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.db.database import get_db
from app.db.models import AnalysisStatus, ArtifactEdgeType
from app.db.orm import AnalysisModel, ArtifactModel, Base
from app.main import app
from app.services.quarantine import quarantine_service
from app.services.task_runner import task_runner
from app.triage.archive_extractor import (
    ArchiveExtractionError,
    InvalidPasswordError,
    ZipBombError,
    ZipSlipError,
    extract_archive,
    is_safe_member_path,
)
from app.triage.pipeline import TriagePipeline


@pytest_asyncio.fixture
async def test_env():
    temp_dir = Path(tempfile.mkdtemp(prefix="marea_archive_test_"))
    original_dir = quarantine_service.storage_dir
    quarantine_service.storage_dir = temp_dir

    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    TestSession = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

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

    yield {"session_maker": TestSession, "quarantine_dir": temp_dir}

    task_runner.session_maker = None
    app.dependency_overrides.clear()
    await engine.dispose()
    quarantine_service.storage_dir = original_dir
    shutil.rmtree(temp_dir, ignore_errors=True)


def build_synthetic_pe_bytes() -> bytes:
    """Builds a minimal valid PE32 byte structure for child artifact testing."""
    dos_header = bytearray(64)
    dos_header[0:2] = b"MZ"
    dos_header[0x3C:0x40] = (64).to_bytes(4, byteorder="little")

    pe_sig = b"PE\x00\x00"
    file_header = (
        (0x014C).to_bytes(2, "little") +  # Machine (x86)
        (1).to_bytes(2, "little") +       # NumberOfSections
        (0).to_bytes(4, "little") +       # TimeDateStamp
        (0).to_bytes(4, "little") +       # PointerToSymbolTable
        (0).to_bytes(4, "little") +       # NumberOfSymbols
        (224).to_bytes(2, "little") +     # SizeOfOptionalHeader
        (0x0102).to_bytes(2, "little")    # Characteristics (EXECUTABLE_IMAGE | 32BIT_MACHINE)
    )
    opt_header = bytearray(224)
    opt_header[0:2] = (0x010B).to_bytes(2, "little")  # Magic PE32
    opt_header[16:20] = (0x1000).to_bytes(4, "little")  # AddressOfEntryPoint
    opt_header[28:32] = (0x00400000).to_bytes(4, "little")  # ImageBase
    opt_header[32:36] = (0x1000).to_bytes(4, "little")  # SectionAlignment
    opt_header[36:40] = (0x200).to_bytes(4, "little")   # FileAlignment
    opt_header[56:60] = (0x3000).to_bytes(4, "little")  # SizeOfImage
    opt_header[60:64] = (0x400).to_bytes(4, "little")   # SizeOfHeaders

    # Section header .text
    sec_text = bytearray(40)
    sec_text[0:5] = b".text"
    sec_text[8:12] = (0x500).to_bytes(4, "little")     # VirtualSize
    sec_text[12:16] = (0x1000).to_bytes(4, "little")   # VirtualAddress
    sec_text[16:20] = (0x200).to_bytes(4, "little")    # SizeOfRawData
    sec_text[20:24] = (0x400).to_bytes(4, "little")    # PointerToRawData
    sec_text[36:40] = (0x60000020).to_bytes(4, "little")  # Characteristics

    header_block = bytes(dos_header) + pe_sig + file_header + bytes(opt_header) + bytes(sec_text)
    header_block = header_block.ljust(0x400, b"\x00")

    # Code payload
    code_body = b"\x90" * 0x200
    return header_block + code_body


def test_is_safe_member_path():
    """Verify Zip-Slip detection across different path variations."""
    assert is_safe_member_path("sample.exe")
    assert is_safe_member_path("bin/sample.exe")
    assert is_safe_member_path("sub1/sub2/payload.bin")

    # Traversal attempts
    assert not is_safe_member_path("../evil.exe")
    assert not is_safe_member_path("../../evil.exe")
    assert not is_safe_member_path("sub/../../evil.exe")
    assert not is_safe_member_path("..")
    assert not is_safe_member_path(".")

    # Absolute paths
    assert not is_safe_member_path("/etc/passwd")
    assert not is_safe_member_path("/payload.bin")
    assert not is_safe_member_path("C:/Windows/System32/cmd.exe")
    assert not is_safe_member_path("C:\\Windows\\System32\\cmd.exe")

    # Backslash traversal
    assert not is_safe_member_path("..\\evil.exe")
    assert not is_safe_member_path("sub\\..\\..\\evil.exe")


def test_extract_archive_unencrypted():
    """Verify unencrypted ZIP extraction."""
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED) as zf:
        zf.writestr("test1.txt", b"Hello World 1")
        zf.writestr("sub/test2.txt", b"Hello World 2")

    buf.seek(0)
    files = extract_archive(buf)
    assert len(files) == 2
    names = {f["name"] for f in files}
    assert "test1.txt" in names
    assert "test2.txt" in names

    f1 = next(f for f in files if f["name"] == "test1.txt")
    assert f1["data"] == b"Hello World 1"
    assert f1["size"] == 13


def test_extract_archive_aes_valid_password():
    """Verify AES-256 encrypted ZIP extraction with correct password."""
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("malware_payload.exe", b"MZ\x90\x00synthetic_payload")

    buf.seek(0)
    files = extract_archive(buf, password="infected")
    assert len(files) == 1
    assert files[0]["name"] == "malware_payload.exe"
    assert files[0]["data"] == b"MZ\x90\x00synthetic_payload"


def test_extract_archive_aes_wrong_password():
    """Verify AES-256 encrypted ZIP extraction with wrong password raises InvalidPasswordError."""
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("malware_payload.exe", b"MZ\x90\x00synthetic_payload")

    buf.seek(0)
    with pytest.raises(InvalidPasswordError) as exc_info:
        extract_archive(buf, password="wrong_password")
    assert "Invalid or missing ZIP password" in str(exc_info.value)


def test_extract_archive_aes_missing_password():
    """Verify AES-256 encrypted ZIP extraction without password raises InvalidPasswordError."""
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("malware_payload.exe", b"MZ\x90\x00synthetic_payload")

    buf.seek(0)
    with pytest.raises(InvalidPasswordError) as exc_info:
        extract_archive(buf, password=None)
    assert "Invalid or missing ZIP password" in str(exc_info.value)


def test_extract_archive_zip_slip_rejection():
    """Verify ZipSlipError is raised when an entry attempts path traversal."""
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w") as zf:
        zf.writestr("../../etc/cron.d/evil", b"* * * * * root /tmp/evil.sh")

    buf.seek(0)
    with pytest.raises(ZipSlipError) as exc_info:
        extract_archive(buf)
    assert "Zip-Slip path traversal attempt detected" in str(exc_info.value)


def test_extract_archive_max_files_limit():
    """Verify ZipBombError is raised when file count exceeds max_files limit."""
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w") as zf:
        for i in range(25):
            zf.writestr(f"file_{i}.bin", b"X" * 10)

    buf.seek(0)
    with pytest.raises(ZipBombError) as exc_info:
        extract_archive(buf, max_files=20)
    assert "maximum file count limit" in str(exc_info.value)


def test_extract_archive_max_unpacked_size_limit():
    """Verify ZipBombError is raised when cumulative uncompressed size exceeds limit."""
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED) as zf:
        zf.writestr("bigfile.bin", b"A" * 5000)

    buf.seek(0)
    with pytest.raises(ZipBombError) as exc_info:
        extract_archive(buf, max_unpacked_size_bytes=1000)
    assert "exceeds limit" in str(exc_info.value)


@pytest.mark.asyncio
async def test_triage_pipeline_password_protected_zip(test_env):
    """
    Integration test:
    1. Uploads password-protected ZIP archive containing a synthetic PE binary.
    2. Runs TriagePipeline with archive_password.
    3. Confirms ROOT artifact is ZIP and child artifact is EXTRACTED_FROM_ARCHIVE.
    4. Confirms child artifact is deterministically triaged as PE.
    """
    pe_data = build_synthetic_pe_bytes()
    zip_buf = io.BytesIO()
    with pyzipper.AESZipFile(zip_buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("trojan.exe", pe_data)

    zip_bytes = zip_buf.getvalue()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Ingest ZIP with password
        files = {"file": ("malware_bundle.zip", io.BytesIO(zip_bytes), "application/zip")}
        data = {"llm_profile": "local", "archive_password": "infected"}
        post_resp = await client.post("/api/v1/analyses", files=files, data=data)
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        # Run deterministic triage pipeline
        session_maker = test_env["session_maker"]
        async with session_maker() as session:
            pipeline = TriagePipeline(db=session)
            await pipeline.execute(uuid.UUID(analysis_id))

        # Check analysis state
        async with session_maker() as session:
            stmt = (
                select(ArtifactModel)
                .where(ArtifactModel.analysis_id == uuid.UUID(analysis_id))
                .order_by(ArtifactModel.artifact_index)
            )
            res = await session.execute(stmt)
            artifacts = list(res.scalars().all())

            # Must have root ZIP + extracted trojan.exe
            assert len(artifacts) >= 2
            root = artifacts[0]
            child = artifacts[1]

            assert root.artifact_index == 0
            assert root.edge_type == ArtifactEdgeType.ROOT.value
            assert root.triage_metadata.get("format") == "ZIP"
            assert root.triage_metadata.get("format_details", {}).get("extracted_files_count") == 1

            assert child.artifact_index == 1
            assert child.edge_type == ArtifactEdgeType.EXTRACTED_FROM_ARCHIVE.value
            assert child.triage_metadata.get("format") == "PE"
            assert child.parent_artifact_id == root.id


@pytest.mark.asyncio
async def test_triage_pipeline_wrong_password_fails_gracefully(test_env):
    """
    Integration test:
    Uploading an encrypted ZIP with the wrong password transitions analysis to FAILED
    with 'Invalid or missing ZIP password'.
    """
    pe_data = build_synthetic_pe_bytes()
    zip_buf = io.BytesIO()
    with pyzipper.AESZipFile(zip_buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        zf.writestr("trojan.exe", pe_data)

    zip_bytes = zip_buf.getvalue()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Ingest with wrong password
        files = {"file": ("encrypted.zip", io.BytesIO(zip_bytes), "application/zip")}
        data = {"llm_profile": "local", "archive_password": "bad_password"}
        post_resp = await client.post("/api/v1/analyses", files=files, data=data)
        assert post_resp.status_code == 201
        analysis_id = post_resp.json()["analysis_id"]

        # Execute triage pipeline
        session_maker = test_env["session_maker"]
        async with session_maker() as session:
            pipeline = TriagePipeline(db=session)
            await pipeline.execute(uuid.UUID(analysis_id))

        # Check analysis record
        async with session_maker() as session:
            stmt_analysis = select(AnalysisModel).where(AnalysisModel.id == uuid.UUID(analysis_id))
            res_analysis = await session.execute(stmt_analysis)
            analysis = res_analysis.scalars().first()

            assert analysis is not None
            assert analysis.status == AnalysisStatus.FAILED.value

            # Check root artifact error message
            stmt_art = select(ArtifactModel).where(
                ArtifactModel.analysis_id == uuid.UUID(analysis_id),
                ArtifactModel.artifact_index == 0
            )
            res_art = await session.execute(stmt_art)
            root_art = res_art.scalars().first()

            assert root_art is not None
            assert "Invalid or missing ZIP password" in root_art.triage_metadata.get("error", "")
