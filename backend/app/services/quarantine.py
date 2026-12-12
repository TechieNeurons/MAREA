"""
Quarantine Storage Service for MAREA.
Handles safe, chunked streaming of untrusted binaries, concurrent cryptographic
hashing (SHA-256 & MD5), and atomic file placement.
"""

from __future__ import annotations

import hashlib
import logging
import os
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Any, Optional

import aiofiles
from fastapi import HTTPException, UploadFile, status

from app.config import settings

logger = logging.getLogger("marea.quarantine")

CHUNK_SIZE = 64 * 1024  # 64 KB streaming chunk


@dataclass
class QuarantineResult:
    sha256: str
    md5: str
    size_bytes: int
    storage_path: str
    original_filename: str
    mime_type: Optional[str]
    file_type: Optional[str]
    metadata: Dict[str, Any]


def detect_file_type(header: bytes) -> tuple[str, str]:
    """
    Lightweight, dependency-free magic bytes identification for common binary
    and script malware containers.
    """
    if len(header) >= 2 and header[:2] == b"MZ":
        return "application/x-dosexec", "PE32/PE32+ Executable or DLL"
    elif len(header) >= 4 and header[:4] == b"\x7fELF":
        return "application/x-executable", "ELF Executable or Shared Object"
    elif len(header) >= 4 and header[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "application/x-mach-binary", "Mach-O Binary"
    elif len(header) >= 4 and header[:4] == b"PK\x03\x04":
        return "application/zip", "ZIP Archive / Office OpenXML / APK"
    elif len(header) >= 8 and header[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "application/x-ole-storage", "Microsoft Office OLE Compound Document"
    elif len(header) >= 2 and header[:2] == b"\x1f\x8b":
        return "application/gzip", "GZIP Archive"
    elif len(header) >= 6 and header[:6] == b"7z\xbc\xaf\x27\x1c":
        return "application/x-7z-compressed", "7-Zip Archive"
    elif len(header) >= 7 and header[:7] == b"Rar!\x1a\x07\x00" or (len(header) >= 4 and header[:4] == b"Rar!"):
        return "application/x-rar", "RAR Archive"
    elif len(header) >= 4 and header[:4] == b"%PDF":
        return "application/pdf", "PDF Document"
    elif header.startswith(b"#!/bin/") or header.startswith(b"#!/usr/bin/"):
        return "text/x-shellscript", "Shell Script"
    elif header.startswith(b"<?php"):
        return "application/x-php", "PHP Script"
    else:
        # Check if ASCII / UTF-8 text
        try:
            header[:512].decode("utf-8")
            return "text/plain", "Text / Script File"
        except UnicodeDecodeError:
            return "application/octet-stream", "Raw Binary / Data Stream"


class QuarantineService:
    def __init__(self, storage_dir: Optional[Path] = None):
        self.storage_dir = storage_dir or settings.QUARANTINE_DIR

    def ensure_storage_ready(self) -> None:
        """Ensures quarantine directory exists and is strictly permissioned."""
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        try:
            # Set restrictive directory permissions on POSIX systems
            os.chmod(self.storage_dir, 0o700)
        except (AttributeError, OSError):
            pass

    def check_health(self) -> bool:
        """Verifies directory accessibility and writeability."""
        try:
            self.ensure_storage_ready()
            test_file = self.storage_dir / f".healthcheck_{uuid.uuid4().hex}"
            test_file.write_text("ok", encoding="utf-8")
            test_file.unlink(missing_ok=True)
            return True
        except Exception as exc:
            logger.error(f"Quarantine storage health probe failed: {exc}")
            return False

    async def stream_and_quarantine(self, file: UploadFile) -> QuarantineResult:
        """
        Streams uploaded file directly into quarantine directory, calculating
        SHA-256 and MD5 hashes concurrently, and renames the file to its SHA-256 hash.
        """
        self.ensure_storage_ready()

        original_filename = file.filename or "unknown_sample.bin"
        temp_filename = f"tmp_{uuid.uuid4().hex}.part"
        temp_filepath = self.storage_dir / temp_filename

        sha256_hasher = hashlib.sha256()
        md5_hasher = hashlib.md5()
        total_bytes = 0
        header_sample = bytearray()

        try:
            async with aiofiles.open(temp_filepath, "wb") as f_out:
                while True:
                    chunk = await file.read(CHUNK_SIZE)
                    if not chunk:
                        break

                    total_bytes += len(chunk)
                    if total_bytes > settings.max_upload_size_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail=f"File exceeds maximum allowed upload size ({settings.MAX_UPLOAD_SIZE_MB} MB).",
                        )

                    sha256_hasher.update(chunk)
                    md5_hasher.update(chunk)

                    if len(header_sample) < 512:
                        header_sample.extend(chunk[: 512 - len(header_sample)])

                    await f_out.write(chunk)

            if total_bytes == 0:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Uploaded file is empty (0 bytes).",
                )

            sha256_hex = sha256_hasher.hexdigest()
            md5_hex = md5_hasher.hexdigest()

            # Atomic placement by SHA-256
            final_filepath = self.storage_dir / f"{sha256_hex}.bin"

            # If sample already exists with same hash, remove partial file
            if final_filepath.exists():
                logger.info(f"Sample with SHA-256 {sha256_hex} already exists in quarantine.")
                temp_filepath.unlink(missing_ok=True)
            else:
                shutil.move(str(temp_filepath), str(final_filepath))
                try:
                    os.chmod(final_filepath, 0o600)
                except (AttributeError, OSError):
                    pass

            mime_type, file_type = detect_file_type(bytes(header_sample))

            metadata = {
                "original_filename": original_filename,
                "first_header_bytes_hex": bytes(header_sample[:32]).hex(),
                "file_type_heuristic": file_type,
            }

            return QuarantineResult(
                sha256=sha256_hex,
                md5=md5_hex,
                size_bytes=total_bytes,
                storage_path=str(final_filepath),
                original_filename=original_filename,
                mime_type=mime_type,
                file_type=file_type,
                metadata=metadata,
            )

        except Exception as exc:
            # Clean up partial upload file if an error occurs
            if temp_filepath.exists():
                temp_filepath.unlink(missing_ok=True)
            logger.error(f"Error while quarantining sample '{original_filename}': {exc}")
            raise

    def quarantine_bytes(
        self,
        data: bytes,
        original_filename: str = "extracted_artifact.bin",
        custom_metadata: Optional[Dict[str, Any]] = None,
    ) -> QuarantineResult:
        """
        Saves in-memory binary or decoded data (e.g., carved PE, macro text, shellcode)
        atomically into quarantine storage indexed by its SHA-256 hash.
        """
        self.ensure_storage_ready()

        sha256_hex = hashlib.sha256(data).hexdigest()
        md5_hex = hashlib.md5(data).hexdigest()
        size_bytes = len(data)

        final_filepath = self.storage_dir / f"{sha256_hex}.bin"

        if not final_filepath.exists():
            temp_filepath = self.storage_dir / f"tmp_{uuid.uuid4().hex}.part"
            temp_filepath.write_bytes(data)
            shutil.move(str(temp_filepath), str(final_filepath))
            try:
                os.chmod(final_filepath, 0o600)
            except (AttributeError, OSError):
                pass

        header_sample = data[:512]
        mime_type, file_type = detect_file_type(header_sample)

        meta = {
            "original_filename": original_filename,
            "first_header_bytes_hex": header_sample[:32].hex(),
            "file_type_heuristic": file_type,
        }
        if custom_metadata:
            meta.update(custom_metadata)

        return QuarantineResult(
            sha256=sha256_hex,
            md5=md5_hex,
            size_bytes=size_bytes,
            storage_path=str(final_filepath),
            original_filename=original_filename,
            mime_type=mime_type,
            file_type=file_type,
            metadata=meta,
        )


quarantine_service = QuarantineService()
