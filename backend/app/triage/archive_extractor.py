"""
Safe ZIP Archive Extractor for MAREA.
Supports unencrypted, standard ZipCrypto, and AES-256 encrypted ZIP archives via pyzipper.
Enforces strict Zip-Slip path-traversal protection, file count limits, and unpacking size limits.
"""

from __future__ import annotations

import io
import logging
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Union

import pyzipper

logger = logging.getLogger("marea.triage.archive_extractor")

MAX_FILES_LIMIT = 20
MAX_UNPACKED_SIZE_LIMIT = 100 * 1024 * 1024  # 100 MB


class ArchiveExtractionError(Exception):
    """Base exception for archive extraction errors."""
    pass


class InvalidPasswordError(ArchiveExtractionError):
    """Raised when an encrypted archive is missing a password or provided an incorrect password."""
    pass


class ZipSlipError(ArchiveExtractionError):
    """Raised when Zip-Slip path traversal is detected in an archive entry."""
    pass


class ZipBombError(ArchiveExtractionError):
    """Raised when an archive exceeds size or member count safety guardrails."""
    pass


def is_safe_member_path(path_str: str) -> bool:
    """
    Validates that a member path inside a ZIP archive cannot escape its extraction root
    (Zip-Slip vulnerability prevention).
    Rejects:
    - Absolute POSIX and Windows paths (e.g. /etc/passwd, C:\\Windows\\cmd.exe)
    - Relative parent directory traversals ('..' components)
    - Drive-relative paths
    """
    if not path_str:
        return False

    # Normalize backslashes to forward slashes for cross-platform zip consistency
    normalized = path_str.replace("\\", "/")

    if normalized in (".", ".."):
        return False

    # Reject leading slashes or Windows drive specifiers (e.g., C:/)
    if normalized.startswith("/") or normalized.startswith("//"):
        return False
    if len(normalized) > 1 and normalized[1] == ":":
        return False

    posix_path = PurePosixPath(normalized)
    if posix_path.is_absolute():
        return False

    # Check for any parent directory traversal in path parts
    if not posix_path.parts:
        return False

    for part in posix_path.parts:
        if part in ("..", "."):
            return False

    return True


def extract_archive(
    archive_input: Union[str, Path, bytes, io.BytesIO],
    password: Optional[str] = None,
    max_files: int = MAX_FILES_LIMIT,
    max_unpacked_size_bytes: int = MAX_UNPACKED_SIZE_LIMIT,
) -> List[Dict[str, Any]]:
    """
    Safely extracts all files from a ZIP archive (including AES-256 and ZipCrypto encrypted archives).

    Args:
        archive_input: File path (str or Path), raw bytes, or BytesIO buffer containing the ZIP.
        password: Optional decryption password.
        max_files: Maximum allowed number of extracted files (default: 20).
        max_unpacked_size_bytes: Maximum total uncompressed size across all files (default: 100 MB).

    Returns:
        List of dicts: [
            {"name": str, "relative_path": str, "data": bytes, "size": int}
        ]

    Raises:
        InvalidPasswordError: If the archive is encrypted and password is missing or invalid.
        ZipSlipError: If any archive entry attempts directory traversal.
        ZipBombError: If file count or uncompressed size exceeds safety limits.
        ArchiveExtractionError: If the archive is corrupt or cannot be processed.
    """
    if isinstance(archive_input, (str, Path)):
        source: Union[Path, io.BytesIO] = Path(archive_input)
    elif isinstance(archive_input, bytes):
        source = io.BytesIO(archive_input)
    elif isinstance(archive_input, io.BytesIO):
        source = archive_input
    else:
        raise ArchiveExtractionError(f"Unsupported archive input type: {type(archive_input)}")

    pwd_bytes: Optional[bytes] = None
    if password is not None:
        if isinstance(password, str):
            pwd_bytes = password.encode("utf-8")
        elif isinstance(password, bytes):
            pwd_bytes = password

    extracted_files: List[Dict[str, Any]] = []
    total_unpacked_bytes = 0

    try:
        with pyzipper.AESZipFile(source) as zf:
            if pwd_bytes:
                zf.setpassword(pwd_bytes)

            infolist = zf.infolist()
            # Filter out directory entries
            file_entries = [
                info for info in infolist
                if not info.is_dir()
                and not info.filename.endswith("/")
                and not info.filename.endswith("\\")
            ]

            if len(file_entries) > max_files:
                raise ZipBombError(
                    f"Archive exceeds maximum file count limit ({max_files}). "
                    f"Contains {len(file_entries)} file entries."
                )

            for info in file_entries:
                # 1. Zip-Slip Path Traversal Protection
                if not is_safe_member_path(info.filename):
                    raise ZipSlipError(
                        f"Zip-Slip path traversal attempt detected in filename: '{info.filename}'"
                    )

                # 2. File size pre-check (based on header, if reliable)
                if info.file_size > max_unpacked_size_bytes:
                    raise ZipBombError(
                        f"File '{info.filename}' declared size ({info.file_size} bytes) "
                        f"exceeds limit ({max_unpacked_size_bytes} bytes)."
                    )

                # 3. Read data safely with password error handling
                try:
                    file_data = zf.read(info, pwd=pwd_bytes)
                except (RuntimeError, pyzipper.BadZipFile, pyzipper.zipfile.BadZipfile) as err:
                    err_msg = str(err).lower()
                    if (
                        "password" in err_msg
                        or "encrypted" in err_msg
                        or info.is_encrypted()
                        or (info.flag_bits & 0x1)
                    ):
                        raise InvalidPasswordError("Invalid or missing ZIP password") from err
                    raise ArchiveExtractionError(
                        f"Failed to read archive entry '{info.filename}': {err}"
                    ) from err
                except Exception as err:
                    if info.is_encrypted() or (info.flag_bits & 0x1):
                        raise InvalidPasswordError("Invalid or missing ZIP password") from err
                    raise ArchiveExtractionError(
                        f"Unexpected error extracting '{info.filename}': {err}"
                    ) from err

                total_unpacked_bytes += len(file_data)
                if total_unpacked_bytes > max_unpacked_size_bytes:
                    raise ZipBombError(
                        f"Total unpacked archive size exceeds limit ({max_unpacked_size_bytes} bytes)."
                    )

                file_name = PurePosixPath(info.filename.replace("\\", "/")).name or info.filename
                extracted_files.append({
                    "name": file_name,
                    "relative_path": info.filename,
                    "data": file_data,
                    "size": len(file_data),
                })

    except (InvalidPasswordError, ZipSlipError, ZipBombError, ArchiveExtractionError):
        raise
    except pyzipper.BadZipFile as bz_err:
        raise ArchiveExtractionError(f"Corrupted or invalid ZIP archive: {bz_err}") from bz_err
    except Exception as exc:
        raise ArchiveExtractionError(f"Failed to open ZIP archive: {exc}") from exc

    return extracted_files
