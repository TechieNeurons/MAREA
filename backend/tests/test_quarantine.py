"""
Unit tests for Quarantine Storage Service and Magic Bytes Identification.
"""

import hashlib
import io
import shutil
import tempfile
from pathlib import Path
import pytest
from fastapi import HTTPException, UploadFile

from app.services.quarantine import QuarantineService, detect_file_type


def test_magic_bytes_detection():
    """Verify accurate detection of critical binary and archive formats."""
    # PE executable (MZ header)
    mime, desc = detect_file_type(b"MZ\x90\x00\x03\x00\x00\x00")
    assert mime == "application/x-dosexec"
    assert "PE32" in desc

    # ELF executable
    mime, desc = detect_file_type(b"\x7fELF\x02\x01\x01\x00")
    assert mime == "application/x-executable"
    assert "ELF" in desc

    # ZIP / OpenXML archive
    mime, desc = detect_file_type(b"PK\x03\x04\x14\x00\x06\x00")
    assert mime == "application/zip"
    assert "ZIP" in desc

    # Microsoft Office OLE document
    mime, desc = detect_file_type(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
    assert mime == "application/x-ole-storage"
    assert "OLE" in desc

    # GZIP archive
    mime, desc = detect_file_type(b"\x1f\x8b\x08\x00")
    assert mime == "application/gzip"

    # 7-Zip archive
    mime, desc = detect_file_type(b"7z\xbc\xaf\x27\x1c")
    assert mime == "application/x-7z-compressed"

    # PDF document
    mime, desc = detect_file_type(b"%PDF-1.7\r\n")
    assert mime == "application/pdf"

    # Shell script
    mime, desc = detect_file_type(b"#!/bin/bash\necho 'payload'")
    assert mime == "text/x-shellscript"

    # Raw arbitrary binary
    mime, desc = detect_file_type(b"\xde\xad\xbe\xef\xca\xfe\xba\xbe")
    assert mime == "application/octet-stream"


@pytest.mark.asyncio
async def test_quarantine_service_stream_and_hash():
    """Verify chunked streaming, SHA-256 calculation, and atomic storage."""
    temp_dir = Path(tempfile.mkdtemp(prefix="marea_test_quarantine_"))
    try:
        service = QuarantineService(storage_dir=temp_dir)
        assert service.check_health() is True

        sample_bytes = b"MZ\x90\x00TestMalwarePayload" + b"X" * 1024
        expected_sha256 = hashlib.sha256(sample_bytes).hexdigest()
        expected_md5 = hashlib.md5(sample_bytes).hexdigest()

        # Wrap in FastAPI UploadFile
        upload_file = UploadFile(
            file=io.BytesIO(sample_bytes),
            filename="trojan.dll",
        )

        result = await service.stream_and_quarantine(upload_file)

        assert result.sha256 == expected_sha256
        assert result.md5 == expected_md5
        assert result.size_bytes == len(sample_bytes)
        assert result.original_filename == "trojan.dll"
        assert result.mime_type == "application/x-dosexec"

        # Verify physical file existence in quarantine directory
        quarantined_file = temp_dir / f"{expected_sha256}.bin"
        assert quarantined_file.exists()
        assert quarantined_file.read_bytes() == sample_bytes

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@pytest.mark.asyncio
async def test_quarantine_rejects_empty_file():
    """Ensure empty files are rejected with HTTP 400 Bad Request."""
    temp_dir = Path(tempfile.mkdtemp(prefix="marea_test_quarantine_"))
    try:
        service = QuarantineService(storage_dir=temp_dir)
        empty_upload = UploadFile(
            file=io.BytesIO(b""),
            filename="empty.exe",
        )

        with pytest.raises(HTTPException) as exc_info:
            await service.stream_and_quarantine(empty_upload)
        assert exc_info.value.status_code == 400
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
