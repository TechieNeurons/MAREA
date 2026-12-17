"""
PE (Portable Executable) Deterministic Analyzer for MAREA.
Extracts headers, sections, imports/exports, packing heuristics, anomalies,
and identifies embedded child PE/ELF payloads or high-entropy resources.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pefile

from app.triage.entropy import calculate_entropy

logger = logging.getLogger("marea.triage.pe")

# Common packer / crypter section names
KNOWN_PACKER_SECTIONS = {
    "upx0", "upx1", "upx2", ".aspack", ".themida", ".vmp0", ".vmp1",
    ".mpress1", ".mpress2", ".pec2", ".nsp0", ".nsp1", ".fsg", ".petite",
    ".enigma1", ".enigma2", "packman", "pebundle",
}

# Suspicious API sets for capability detection
INJECTION_APIS = {
    "virtualallocex", "writeprocessmemory", "createremotethread",
    "queueuserapc", "ntqueueapcthread", "setthreadcontext",
    "zwmapviewofsection", "rtlcreateuserthread",
}

ANTI_DEBUG_APIS = {
    "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
    "outputdebugstringa", "outputdebugstringw", "findwindowa", "findwindoww",
    "gettickcount", "queryperformancecounter",
}


class PEAnalyzer:
    """Deterministic, zero-LLM analyzer for 32-bit and 64-bit Windows PE files."""

    def __init__(self, data: bytes, filename: str = "sample.exe"):
        self.data = data
        self.filename = filename
        self.extractable_children: List[Dict[str, Any]] = []

    def analyze(self) -> Dict[str, Any]:
        """
        Parses PE binary structures and returns structured deterministic findings.
        Returns gracefully with error information if binary is malformed.
        """
        try:
            pe = pefile.PE(data=self.data, fast_load=False)
        except pefile.PEFormatError as err:
            logger.warning(f"File '{self.filename}' is not a valid PE or is corrupted: {err}")
            return {
                "is_valid_pe": False,
                "error": str(err),
            }
        except Exception as exc:
            logger.error(f"Unexpected error parsing PE '{self.filename}': {exc}")
            return {
                "is_valid_pe": False,
                "error": str(exc),
            }

        try:
            # 1. DOS & NT File Headers
            file_header_info = self._parse_file_header(pe)

            # 2. Optional Header
            optional_header_info = self._parse_optional_header(pe)

            # 3. Sections & Entropy
            sections_info, section_heuristics = self._parse_sections(pe)

            # 4. Imports & Exports
            imports_info, import_heuristics = self._parse_imports(pe)
            exports_info = self._parse_exports(pe)

            # 5. Resources & Embedded Blobs
            resources_info = self._parse_resources(pe)

            # 6. Overlay Detection
            overlay_info = self._parse_overlay(pe)

            # 7. Aggregate Packer & Malware Heuristics
            heuristics = self._evaluate_heuristics(
                pe,
                file_header_info,
                optional_header_info,
                sections_info,
                section_heuristics,
                import_heuristics,
                overlay_info,
            )

            # 8. .NET CLR Detection
            is_dotnet = False
            try:
                if hasattr(pe, "OPTIONAL_HEADER") and hasattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY"):
                    com_desc_idx = pefile.DIRECTORY_ENTRY.get("IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR", 14)
                    if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > com_desc_idx:
                        com_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[com_desc_idx]
                        if getattr(com_dir, "VirtualAddress", 0) != 0 and getattr(com_dir, "Size", 0) != 0:
                            is_dotnet = True
                if not is_dotnet and any("mscoree.dll" in (imp.get("dll") or "").lower() for imp in imports_info):
                    is_dotnet = True
            except Exception:
                pass

            pe.close()

            return {
                "is_valid_pe": True,
                "is_dotnet": is_dotnet,
                "headers": {
                    "file_header": file_header_info,
                    "optional_header": optional_header_info,
                },
                "sections": sections_info,
                "imports": imports_info,
                "exports": exports_info,
                "resources": resources_info,
                "overlay": overlay_info,
                "heuristics": heuristics,
                "extractable_children_count": len(self.extractable_children),
            }

        except Exception as exc:
            logger.error(f"Error during PE decomposition of '{self.filename}': {exc}", exc_info=True)
            return {
                "is_valid_pe": False,
                "error": f"Internal PE analysis exception: {exc}",
            }

    def _parse_file_header(self, pe: pefile.PE) -> Dict[str, Any]:
        fh = pe.FILE_HEADER
        ts = fh.TimeDateStamp
        dt_str = "1970-01-01T00:00:00Z"
        try:
            dt_str = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        except (ValueError, OSError, OverflowError):
            pass

        machine_name = pefile.MACHINE_TYPE.get(fh.Machine, f"Unknown ({hex(fh.Machine)})")

        return {
            "machine": machine_name,
            "machine_raw": hex(fh.Machine),
            "number_of_sections": fh.NumberOfSections,
            "timestamp": ts,
            "timestamp_iso": dt_str,
            "characteristics_raw": hex(fh.Characteristics),
            "is_dll": bool(fh.Characteristics & pefile.IMAGE_CHARACTERISTICS["IMAGE_FILE_DLL"]),
            "is_executable": bool(fh.Characteristics & pefile.IMAGE_CHARACTERISTICS["IMAGE_FILE_EXECUTABLE_IMAGE"]),
        }

    def _parse_optional_header(self, pe: pefile.PE) -> Dict[str, Any]:
        if not hasattr(pe, "OPTIONAL_HEADER") or not pe.OPTIONAL_HEADER:
            return {}

        oh = pe.OPTIONAL_HEADER
        is_64bit = oh.Magic == 0x20B  # PE32+
        subsystem_name = pefile.SUBSYSTEM_TYPE.get(oh.Subsystem, f"Subsystem_{oh.Subsystem}")

        return {
            "magic": "PE32+" if is_64bit else "PE32",
            "is_64bit": is_64bit,
            "entry_point": hex(oh.AddressOfEntryPoint),
            "image_base": hex(oh.ImageBase),
            "subsystem": subsystem_name,
            "subsystem_raw": hex(oh.Subsystem),
            "size_of_image": oh.SizeOfImage,
            "size_of_headers": oh.SizeOfHeaders,
            "checksum": hex(oh.CheckSum),
            "dll_characteristics_raw": hex(oh.DllCharacteristics),
            "has_aslr": bool(oh.DllCharacteristics & 0x0040),
            "has_dep": bool(oh.DllCharacteristics & 0x0100),
        }

    def _parse_sections(self, pe: pefile.PE) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        sections_list: List[Dict[str, Any]] = []
        wx_sections: List[str] = []
        packed_named_sections: List[str] = []
        high_entropy_sections: List[str] = []
        anomalous_sections: List[str] = []

        for s in pe.sections:
            try:
                raw_name = s.Name.decode("latin1", errors="ignore").rstrip("\x00")
            except Exception:
                raw_name = "unknown"

            sec_data = s.get_data()
            entropy = calculate_entropy(sec_data)
            chars = s.Characteristics

            is_readable = bool(chars & 0x40000000)
            is_writable = bool(chars & 0x80000000)
            is_executable = bool(chars & 0x20000000)

            # W+X check
            is_wx = is_writable and is_executable
            if is_wx:
                wx_sections.append(raw_name)

            # Packer name check
            if raw_name.lower() in KNOWN_PACKER_SECTIONS or any(p in raw_name.lower() for p in ("upx", "vmp", "aspack")):
                packed_named_sections.append(raw_name)

            # High entropy check (packing/encryption)
            if entropy >= 7.0:
                high_entropy_sections.append(raw_name)

            # Size anomaly (e.g. VirtualSize significantly larger than RawSize)
            is_size_anomaly = False
            if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0:
                is_size_anomaly = True
                anomalous_sections.append(f"{raw_name}: RawSize=0, VirtualSize={s.Misc_VirtualSize}")
            elif s.Misc_VirtualSize > (s.SizeOfRawData * 3) and s.Misc_VirtualSize > 4096:
                is_size_anomaly = True
                anomalous_sections.append(
                    f"{raw_name}: VirtualSize({s.Misc_VirtualSize}) > 3x RawSize({s.SizeOfRawData})"
                )

            sections_list.append({
                "name": raw_name,
                "virtual_address": hex(s.VirtualAddress),
                "virtual_size": s.Misc_VirtualSize,
                "raw_size": s.SizeOfRawData,
                "raw_offset": hex(s.PointerToRawData),
                "entropy": entropy,
                "is_readable": is_readable,
                "is_writable": is_writable,
                "is_executable": is_executable,
                "is_writable_and_executable": is_wx,
                "is_size_anomaly": is_size_anomaly,
                "characteristics_raw": hex(chars),
            })

        heuristics = {
            "wx_sections": wx_sections,
            "packed_named_sections": packed_named_sections,
            "high_entropy_sections": high_entropy_sections,
            "anomalous_sections": anomalous_sections,
        }
        return sections_list, heuristics

    def _parse_imports(self, pe: pefile.PE) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        imports_list: List[Dict[str, Any]] = []
        found_injection_apis: List[str] = []
        found_anti_debug_apis: List[str] = []

        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return [], {"injection_apis": [], "anti_debug_apis": []}

        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("latin1", errors="ignore") if entry.dll else "unknown.dll"
            imported_funcs: List[Dict[str, Any]] = []

            for imp in entry.imports:
                fn_name = imp.name.decode("latin1", errors="ignore") if imp.name else f"Ordinal_{imp.ordinal}"
                address = hex(imp.address) if imp.address else None
                imported_funcs.append({
                    "name": fn_name,
                    "address": address,
                    "ordinal": imp.ordinal,
                })

                fn_lower = fn_name.lower()
                if fn_lower in INJECTION_APIS:
                    found_injection_apis.append(fn_name)
                if fn_lower in ANTI_DEBUG_APIS:
                    found_anti_debug_apis.append(fn_name)

            imports_list.append({
                "dll": dll_name,
                "functions_count": len(imported_funcs),
                "functions": imported_funcs,
            })

        heuristics = {
            "injection_apis": list(set(found_injection_apis)),
            "anti_debug_apis": list(set(found_anti_debug_apis)),
        }
        return imports_list, heuristics

    def _parse_exports(self, pe: pefile.PE) -> Dict[str, Any]:
        if not hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            return {"exports_count": 0, "functions": []}

        export_dir = pe.DIRECTORY_ENTRY_EXPORT
        dll_name = export_dir.name.decode("latin1", errors="ignore") if export_dir.name else None
        funcs = []

        for exp in export_dir.symbols:
            name = exp.name.decode("latin1", errors="ignore") if exp.name else f"Ordinal_{exp.ordinal}"
            funcs.append({
                "name": name,
                "ordinal": exp.ordinal,
                "address": hex(pe.OPTIONAL_HEADER.ImageBase + exp.address) if exp.address else None,
            })

        return {
            "dll_name": dll_name,
            "exports_count": len(funcs),
            "functions": funcs,
        }

    def _parse_resources(self, pe: pefile.PE) -> List[Dict[str, Any]]:
        resources_list: List[Dict[str, Any]] = []
        if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            return resources_list

        for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            type_id = res_type.id if res_type.id is not None else str(res_type.name)
            type_name = pefile.RESOURCE_TYPE.get(res_type.id, str(type_id))

            if not hasattr(res_type, "directory"):
                continue

            for res_id in res_type.directory.entries:
                if not hasattr(res_id, "directory"):
                    continue

                for res_lang in res_id.directory.entries:
                    if hasattr(res_lang, "data"):
                        data_rva = res_lang.data.struct.OffsetToData
                        size = res_lang.data.struct.Size
                        res_data = pe.get_data(data_rva, size)
                        entropy = calculate_entropy(res_data)

                        # Check for embedded PE or ELF
                        has_embedded_pe = len(res_data) >= 64 and res_data.startswith(b"MZ")
                        has_embedded_elf = len(res_data) >= 64 and res_data.startswith(b"\x7fELF")
                        is_high_entropy = entropy >= 7.0 and size >= 256
                        
                        # Skip high entropy carving for naturally compressed image formats
                        is_icon_or_bitmap = type_id in (2, 3, 14) or type_name in ("RT_BITMAP", "RT_ICON", "RT_GROUP_ICON")
                        should_carve_entropy = is_high_entropy and not is_icon_or_bitmap

                        res_entry = {
                            "type": type_name,
                            "type_id": str(type_id),
                            "name_or_id": str(res_id.id or res_id.name),
                            "rva": hex(data_rva),
                            "size_bytes": size,
                            "entropy": entropy,
                            "has_embedded_pe": has_embedded_pe,
                            "has_embedded_elf": has_embedded_elf,
                            "is_high_entropy": is_high_entropy,
                        }
                        resources_list.append(res_entry)

                        # Queue for child artifact extraction
                        if has_embedded_pe:
                            self.extractable_children.append({
                                "edge_type": "EXTRACTED_PE",
                                "name": f"resource_{type_name}_{res_id.id}.exe",
                                "data": res_data,
                                "offset": data_rva,
                                "entropy": entropy,
                                "source": f"PE Resource ({type_name})",
                            })
                        elif has_embedded_elf:
                            self.extractable_children.append({
                                "edge_type": "EXTRACTED_RESOURCE",
                                "name": f"resource_{type_name}_{res_id.id}.elf",
                                "data": res_data,
                                "offset": data_rva,
                                "entropy": entropy,
                                "source": f"PE Resource ({type_name})",
                            })
                        elif should_carve_entropy:
                            self.extractable_children.append({
                                "edge_type": "EXTRACTED_RESOURCE",
                                "name": f"resource_{type_name}_{res_id.id}.bin",
                                "data": res_data,
                                "offset": data_rva,
                                "entropy": entropy,
                                "source": f"PE Resource ({type_name}) [High Entropy]",
                            })

        return resources_list

    def _parse_overlay(self, pe: pefile.PE) -> Dict[str, Any]:
        try:
            overlay_data = pe.get_overlay()
            if not overlay_data:
                return {"has_overlay": False, "size_bytes": 0}

            overlay_offset = pe.get_overlay_data_start_offset()
            if overlay_offset is None:
                overlay_offset = len(self.data) - len(overlay_data)

            overlay_size = len(overlay_data)
            entropy = calculate_entropy(overlay_data)
            has_embedded_pe = len(overlay_data) >= 64 and overlay_data.startswith(b"MZ")
            has_embedded_elf = len(overlay_data) >= 64 and overlay_data.startswith(b"\x7fELF")

            if has_embedded_pe:
                self.extractable_children.append({
                    "edge_type": "EXTRACTED_PE",
                    "name": "pe_overlay_payload.exe",
                    "data": overlay_data,
                    "offset": overlay_offset,
                    "entropy": entropy,
                    "source": "PE Overlay [Embedded MZ]",
                })
            elif has_embedded_elf:
                self.extractable_children.append({
                    "edge_type": "EXTRACTED_RESOURCE",
                    "name": "pe_overlay_payload.elf",
                    "data": overlay_data,
                    "offset": overlay_offset,
                    "entropy": entropy,
                    "source": "PE Overlay [Embedded ELF]",
                })
            elif entropy >= 7.0 and overlay_size >= 512:
                self.extractable_children.append({
                    "edge_type": "EXTRACTED_RESOURCE",
                    "name": "pe_overlay_high_entropy.bin",
                    "data": overlay_data,
                    "offset": overlay_offset,
                    "entropy": entropy,
                    "source": "PE Overlay [High Entropy]",
                })

            return {
                "has_overlay": True,
                "offset": hex(overlay_offset),
                "size_bytes": overlay_size,
                "entropy": entropy,
                "has_embedded_pe": has_embedded_pe,
                "has_embedded_elf": has_embedded_elf,
            }
        except Exception as exc:
            logger.warning(f"Failed to inspect overlay in '{self.filename}': {exc}")
            return {"has_overlay": False, "error": str(exc)}

    def _evaluate_heuristics(
        self,
        pe: pefile.PE,
        file_header: Dict[str, Any],
        optional_header: Dict[str, Any],
        sections: List[Dict[str, Any]],
        section_heuristics: Dict[str, Any],
        import_heuristics: Dict[str, Any],
        overlay_info: Dict[str, Any],
    ) -> Dict[str, Any]:
        reasons: List[str] = []
        is_packed = False

        # 1. Known packer section names
        if section_heuristics["packed_named_sections"]:
            is_packed = True
            reasons.append(f"Packer section names detected: {', '.join(section_heuristics['packed_named_sections'])}")

        # 2. W+X sections
        if section_heuristics["wx_sections"]:
            reasons.append(f"Writable and Executable (W+X) sections: {', '.join(section_heuristics['wx_sections'])}")

        # 3. High entropy sections
        if len(section_heuristics["high_entropy_sections"]) >= 1:
            reasons.append(f"High entropy sections (entropy >= 7.0): {', '.join(section_heuristics['high_entropy_sections'])}")

        # 4. Anomalous section sizes
        if section_heuristics["anomalous_sections"]:
            reasons.append(f"Section size anomalies: {'; '.join(section_heuristics['anomalous_sections'])}")

        # 5. Low import count + high entropy often indicates packed binary
        total_imports = sum(len(imp.get("functions", [])) for imp in getattr(self, "_imports_cache", []))
        if total_imports < 5 and section_heuristics["high_entropy_sections"]:
            is_packed = True
            reasons.append("Very low import count combined with high entropy section (common in packed/crypted malware)")

        # 6. Entry point anomaly (entry point outside of first executable section)
        if optional_header and "entry_point" in optional_header and sections:
            ep_int = int(optional_header["entry_point"], 16)
            # Find which section contains entry point
            ep_section = None
            for s in sections:
                v_addr = int(s["virtual_address"], 16)
                v_size = max(s["virtual_size"], s["raw_size"])
                if v_addr <= ep_int < (v_addr + v_size):
                    ep_section = s["name"]
                    break
            if ep_section and ep_section not in (".text", "CODE"):
                reasons.append(f"Unusual entry point in section '{ep_section}' instead of .text")

        # 7. Process Injection APIs
        if len(import_heuristics["injection_apis"]) >= 2:
            reasons.append(f"Process Injection APIs present: {', '.join(import_heuristics['injection_apis'])}")

        # 8. Anti-Debug APIs
        if len(import_heuristics["anti_debug_apis"]) >= 2:
            reasons.append(f"Anti-Debugging APIs present: {', '.join(import_heuristics['anti_debug_apis'])}")

        return {
            "is_likely_packed": is_packed or len(section_heuristics["high_entropy_sections"]) >= 2,
            "reasons": reasons,
            "injection_apis": import_heuristics["injection_apis"],
            "anti_debug_apis": import_heuristics["anti_debug_apis"],
            "wx_sections": section_heuristics["wx_sections"],
        }
