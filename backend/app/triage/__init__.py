"""
MAREA Triage Package.
Deterministic, non-AI static analysis and recursive artifact extraction.
"""

from app.triage.entropy import calculate_entropy, sliding_window_entropy
from app.triage.pe_analyzer import PEAnalyzer
from app.triage.elf_analyzer import ELFAnalyzer
from app.triage.doc_analyzer import DocumentAnalyzer
from app.triage.signatures import signature_engine
from app.triage.archive_extractor import (
    ArchiveExtractionError,
    InvalidPasswordError,
    ZipSlipError,
    ZipBombError,
    extract_archive,
)

__all__ = [
    "calculate_entropy",
    "sliding_window_entropy",
    "PEAnalyzer",
    "ELFAnalyzer",
    "DocumentAnalyzer",
    "signature_engine",
    "ArchiveExtractionError",
    "InvalidPasswordError",
    "ZipSlipError",
    "ZipBombError",
    "extract_archive",
]

