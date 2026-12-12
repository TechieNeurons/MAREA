"""
ELF (Executable and Linkable Format) Deterministic Analyzer for MAREA.
Extracts ELF headers, segments, sections, dynamic dependencies, and symbols using pyelftools.
"""

from __future__ import annotations

import io
import logging
from typing import Any, Dict, List, Optional

from elftools.common.exceptions import ELFError
from elftools.elf.constants import P_FLAGS
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from app.triage.entropy import calculate_entropy

logger = logging.getLogger("marea.triage.elf")


class ELFAnalyzer:
    """Deterministic, zero-LLM analyzer for 32-bit and 64-bit Linux ELF binaries."""

    def __init__(self, data: bytes, filename: str = "sample.elf"):
        self.data = data
        self.filename = filename
        self.extractable_children: List[Dict[str, Any]] = []

    def analyze(self) -> Dict[str, Any]:
        """
        Parses ELF binary structures and returns structured deterministic findings.
        Returns gracefully with error information if binary is malformed.
        """
        if len(self.data) < 4 or not self.data.startswith(b"\x7fELF"):
            return {
                "is_valid_elf": False,
                "error": "Not a valid ELF binary (missing \\x7fELF magic bytes)",
            }

        stream = io.BytesIO(self.data)
        try:
            elffile = ELFFile(stream)
        except ELFError as err:
            logger.warning(f"File '{self.filename}' is corrupted or malformed ELF: {err}")
            return {
                "is_valid_elf": False,
                "error": str(err),
            }
        except Exception as exc:
            logger.error(f"Unexpected error initializing ELFFile for '{self.filename}': {exc}")
            return {
                "is_valid_elf": False,
                "error": str(exc),
            }

        try:
            # 1. ELF Header
            header_info = self._parse_header(elffile)

            # 2. Program Headers (Segments) & W+X Check
            segments_info, wx_segments = self._parse_segments(elffile)

            # 3. Section Headers & Section Entropies
            sections_info, high_entropy_sections, is_stripped = self._parse_sections(elffile)

            # 4. Dynamic Tags & Imported Libraries (DT_NEEDED)
            needed_libraries, dynamic_symbols = self._parse_dynamic(elffile)

            # 5. Packer & Heuristics Evaluation
            heuristics = self._evaluate_heuristics(
                header_info,
                wx_segments,
                high_entropy_sections,
                is_stripped,
                needed_libraries,
                dynamic_symbols,
            )

            return {
                "is_valid_elf": True,
                "header": header_info,
                "segments": segments_info,
                "sections": sections_info,
                "imported_libraries": needed_libraries,
                "dynamic_symbols_count": len(dynamic_symbols),
                "dynamic_symbols": dynamic_symbols[:100],  # Limit to 100 to avoid bloat
                "is_stripped": is_stripped,
                "heuristics": heuristics,
                "extractable_children_count": len(self.extractable_children),
            }

        except Exception as exc:
            logger.error(f"Error during ELF decomposition of '{self.filename}': {exc}", exc_info=True)
            return {
                "is_valid_elf": False,
                "error": f"Internal ELF analysis exception: {exc}",
            }

    def _parse_header(self, elffile: ELFFile) -> Dict[str, Any]:
        eh = elffile.header
        e_type = eh.get("e_type", "Unknown")
        e_machine = eh.get("e_machine", "Unknown")
        entry_point = eh.get("e_entry", 0)

        return {
            "class": "64-bit" if elffile.elfclass == 64 else "32-bit",
            "endianness": "Little-endian" if elffile.little_endian else "Big-endian",
            "os_abi": eh.get("e_ident", {}).get("EI_OSABI", "Unknown"),
            "abi_version": eh.get("e_ident", {}).get("EI_ABIVERSION", 0),
            "type": str(e_type),
            "machine": str(e_machine),
            "entry_point": hex(entry_point),
            "number_of_segments": elffile.num_segments(),
            "number_of_sections": elffile.num_sections(),
        }

    def _parse_segments(self, elffile: ELFFile) -> Tuple[List[Dict[str, Any]], List[str]]:
        segments_list: List[Dict[str, Any]] = []
        wx_segments: List[str] = []

        for idx, seg in enumerate(elffile.iter_segments()):
            flags = seg.header.p_flags
            is_r = bool(flags & P_FLAGS.PF_R)
            is_w = bool(flags & P_FLAGS.PF_W)
            is_x = bool(flags & P_FLAGS.PF_X)
            is_wx = is_w and is_x

            seg_type = seg.header.p_type
            seg_name = f"Segment #{idx} ({seg_type})"
            if is_wx:
                wx_segments.append(seg_name)

            segments_list.append({
                "index": idx,
                "type": str(seg_type),
                "offset": hex(seg.header.p_offset),
                "vaddr": hex(seg.header.p_vaddr),
                "filesz": seg.header.p_filesz,
                "memsz": seg.header.p_memsz,
                "flags_raw": hex(flags),
                "is_readable": is_r,
                "is_writable": is_w,
                "is_executable": is_x,
                "is_writable_and_executable": is_wx,
            })

        return segments_list, wx_segments

    def _parse_sections(self, elffile: ELFFile) -> Tuple[List[Dict[str, Any]], List[str], bool]:
        sections_list: List[Dict[str, Any]] = []
        high_entropy_sections: List[str] = []
        has_symtab = False

        for idx, sec in enumerate(elffile.iter_sections()):
            sec_name = sec.name or f"sec_{idx}"
            if sec_name == ".symtab":
                has_symtab = True

            sec_data = sec.data()
            entropy = calculate_entropy(sec_data) if sec_data else 0.0

            if entropy >= 7.0 and len(sec_data) >= 256:
                high_entropy_sections.append(sec_name)

            # Check for embedded payloads inside section
            if len(sec_data) >= 64:
                if sec_data.startswith(b"MZ"):
                    self.extractable_children.append({
                        "edge_type": "EXTRACTED_PE",
                        "name": f"{sec_name}_embedded.exe",
                        "data": sec_data,
                        "offset": sec.header.sh_offset,
                        "entropy": entropy,
                        "source": f"ELF Section ({sec_name}) [Embedded MZ]",
                    })
                elif sec_data.startswith(b"\x7fELF") and sec_name not in ("", ".text"):
                    self.extractable_children.append({
                        "edge_type": "EXTRACTED_RESOURCE",
                        "name": f"{sec_name}_embedded.elf",
                        "data": sec_data,
                        "offset": sec.header.sh_offset,
                        "entropy": entropy,
                        "source": f"ELF Section ({sec_name}) [Embedded ELF]",
                    })

            sections_list.append({
                "index": idx,
                "name": sec_name,
                "type": str(sec.header.sh_type),
                "address": hex(sec.header.sh_addr),
                "offset": hex(sec.header.sh_offset),
                "size_bytes": sec.header.sh_size,
                "entropy": entropy,
                "is_high_entropy": entropy >= 7.0,
            })

        is_stripped = not has_symtab
        return sections_list, high_entropy_sections, is_stripped

    def _parse_dynamic(self, elffile: ELFFile) -> Tuple[List[str], List[Dict[str, Any]]]:
        needed_libraries: List[str] = []
        symbols: List[Dict[str, Any]] = []

        for sec in elffile.iter_sections():
            if isinstance(sec, DynamicSection):
                for tag in sec.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        needed_libraries.append(tag.needed)

            if isinstance(sec, SymbolTableSection):
                for sym in sec.iter_symbols():
                    if sym.name:
                        symbols.append({
                            "name": sym.name,
                            "type": str(sym.entry.st_info.type),
                            "binding": str(sym.entry.st_info.bind),
                            "visibility": str(sym.entry.st_other.visibility),
                        })

        return list(set(needed_libraries)), symbols

    def _evaluate_heuristics(
        self,
        header: Dict[str, Any],
        wx_segments: List[str],
        high_entropy_sections: List[str],
        is_stripped: bool,
        libraries: List[str],
        symbols: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        reasons: List[str] = []
        is_likely_packed = False

        # UPX check
        if b"UPX!" in self.data or any("upx" in s.lower() for s in high_entropy_sections):
            is_likely_packed = True
            reasons.append("UPX signature ('UPX!') detected in ELF data")

        # W+X segments
        if wx_segments:
            reasons.append(f"Writable and Executable (W+X) segments detected: {', '.join(wx_segments)}")

        # High entropy sections
        if high_entropy_sections:
            reasons.append(f"High-entropy sections detected: {', '.join(high_entropy_sections)}")
            if len(high_entropy_sections) >= 2:
                is_likely_packed = True

        # Stripped symbol table
        if is_stripped:
            reasons.append("ELF binary is stripped (no .symtab symbol table)")

        # Anti-debugging / process control symbols
        suspicious_syms = {"ptrace", "mprotect", "execve", "fork", "socket", "connect", "unlink"}
        found_suspicious = [s["name"] for s in symbols if s["name"] in suspicious_syms]
        if found_suspicious:
            reasons.append(f"Sensitive Linux system calls detected: {', '.join(set(found_suspicious))}")

        return {
            "is_likely_packed": is_likely_packed,
            "reasons": reasons,
            "wx_segments": wx_segments,
            "high_entropy_sections": high_entropy_sections,
            "sensitive_system_calls": list(set(found_suspicious)),
        }
