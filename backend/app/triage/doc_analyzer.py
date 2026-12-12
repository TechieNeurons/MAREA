"""
Document & PDF Deterministic Static Analyzer for MAREA.
Decomposes Office OLE/OpenXML files (detects VBA macros, auto-exec, template injection)
and inspects PDFs for embedded JavaScript, /OpenAction, /Launch, and /EmbeddedFiles.
"""

from __future__ import annotations

import io
import logging
import re
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from pypdf import PdfReader
from pypdf.errors import PdfReadError

from oletools.olevba import VBA_Parser

from app.triage.entropy import calculate_entropy

logger = logging.getLogger("marea.triage.doc")


class DocumentAnalyzer:
    """Deterministic analyzer for Office documents (OLE/OpenXML) and PDF files."""

    def __init__(self, data: bytes, filename: str = "sample.doc"):
        self.data = data
        self.filename = filename
        self.extractable_children: List[Dict[str, Any]] = []

    def analyze(self) -> Dict[str, Any]:
        """
        Dispatches analysis based on format (PDF or Office Document).
        """
        if self.data.startswith(b"%PDF"):
            return self._analyze_pdf()
        else:
            return self._analyze_office_document()

    def _analyze_office_document(self) -> Dict[str, Any]:
        """
        Analyzes OLE Compound Documents (DOC, XLS, PPT) and
        OpenXML Documents (DOCX, XLSX, PPTX).
        """
        has_macros = False
        vba_modules: List[Dict[str, Any]] = []
        macro_analysis_findings: List[Dict[str, Any]] = []
        external_relationships: List[Dict[str, str]] = []

        # 1. VBA Macro Extraction via oletools
        try:
            vbaparser = VBA_Parser(filename=self.filename, data=self.data)
            has_macros = vbaparser.detect_vba_macros()

            if has_macros:
                all_macro_code_chunks = []
                for subfilename, stream_path, vba_filename, vba_code in vbaparser.extract_macros():
                    module_name = vba_filename or stream_path or "VBA_Module"
                    vba_modules.append({
                        "subfilename": subfilename,
                        "stream_path": stream_path,
                        "vba_filename": vba_filename,
                        "code_length": len(vba_code),
                        "code_preview": vba_code[:500],
                    })
                    all_macro_code_chunks.append(f"' Module: {module_name}\n' Stream: {stream_path}\n{vba_code}\n\n")

                # Analyze macro keywords and patterns
                analysis_results = vbaparser.analyze_macros()
                for kw_type, keyword, description in analysis_results:
                    macro_analysis_findings.append({
                        "type": kw_type,
                        "keyword": keyword,
                        "description": description,
                    })

                # Queue complete macro code as child artifact
                if all_macro_code_chunks:
                    combined_macro_code = "".join(all_macro_code_chunks).encode("utf-8")
                    self.extractable_children.append({
                        "edge_type": "CONTAINS_MACRO",
                        "name": f"{self.filename}_extracted_macros.vba",
                        "data": combined_macro_code,
                        "offset": 0,
                        "entropy": calculate_entropy(combined_macro_code),
                        "source": "Office VBA Macro Parser (olevba)",
                    })

            vbaparser.close()
        except Exception as exc:
            logger.warning(f"Error during olevba parsing of '{self.filename}': {exc}")

        # 2. OpenXML External Template Injection Inspection (.rels files)
        if zipfile.is_zipfile(io.BytesIO(self.data)):
            try:
                with zipfile.ZipFile(io.BytesIO(self.data), "r") as zf:
                    for name in zf.namelist():
                        if name.endswith(".rels"):
                            try:
                                rels_content = zf.read(name)
                                root = ET.fromstring(rels_content)
                                for elem in root.iter():
                                    if elem.tag.endswith("Relationship"):
                                        target_mode = elem.attrib.get("TargetMode", "")
                                        target = elem.attrib.get("Target", "")
                                        rel_type = elem.attrib.get("Type", "")
                                        if target_mode == "External" or target.startswith(("http://", "https://", "ftp://")):
                                            external_relationships.append({
                                                "rel_file": name,
                                                "target": target,
                                                "type": rel_type,
                                                "target_mode": target_mode,
                                            })
                            except Exception as ex_rel:
                                logger.debug(f"Failed parsing rels '{name}': {ex_rel}")
            except Exception as exc_zip:
                logger.debug(f"Zip inspection error for '{self.filename}': {exc_zip}")

        # Evaluate heuristics
        reasons: List[str] = []
        if has_macros:
            reasons.append(f"VBA Macros present ({len(vba_modules)} module(s))")
        auto_exec_triggers = [
            f["keyword"] for f in macro_analysis_findings if f["type"] == "AutoExec"
        ]
        if auto_exec_triggers:
            reasons.append(f"Automated execution triggers: {', '.join(set(auto_exec_triggers))}")
        suspicious_keywords = [
            f["keyword"] for f in macro_analysis_findings if f["type"] == "Suspicious"
        ]
        if suspicious_keywords:
            reasons.append(f"Suspicious VBA functions: {', '.join(set(suspicious_keywords[:10]))}")
        if external_relationships:
            reasons.append(f"Remote external template relationships detected: {len(external_relationships)}")

        return {
            "format": "OFFICE_DOCUMENT",
            "has_macros": has_macros,
            "vba_modules_count": len(vba_modules),
            "vba_modules": vba_modules,
            "macro_findings": macro_analysis_findings,
            "auto_exec_triggers": list(set(auto_exec_triggers)),
            "external_template_injections": external_relationships,
            "heuristics": {
                "is_suspicious": bool(has_macros or external_relationships),
                "reasons": reasons,
            },
            "extractable_children_count": len(self.extractable_children),
        }

    def _analyze_pdf(self) -> Dict[str, Any]:
        """
        Analyzes PDF documents for suspicious actions, embedded JavaScript, and payloads.
        """
        raw_text = self.data.decode("latin1", errors="ignore")

        # 1. Regex inspection of PDF dictionary names
        suspicious_tags = {
            "/JavaScript": len(re.findall(r"/JavaScript\b", raw_text)),
            "/JS": len(re.findall(r"/JS\b", raw_text)),
            "/OpenAction": len(re.findall(r"/OpenAction\b", raw_text)),
            "/AA": len(re.findall(r"/AA\b", raw_text)),
            "/Launch": len(re.findall(r"/Launch\b", raw_text)),
            "/EmbeddedFiles": len(re.findall(r"/EmbeddedFiles\b", raw_text)),
            "/URI": len(re.findall(r"/URI\b", raw_text)),
            "/SubmitForm": len(re.findall(r"/SubmitForm\b", raw_text)),
        }

        # 2. Extract Javascript snippets using pypdf
        javascript_snippets: List[str] = []
        is_encrypted = False
        num_pages = 0

        try:
            reader = PdfReader(io.BytesIO(self.data))
            is_encrypted = reader.is_encrypted
            num_pages = len(reader.pages) if not is_encrypted else 0

            # Scan PDF Root Catalog for OpenAction and Names
            if not is_encrypted:
                root_obj = reader.trailer.get("/Root", {})
                if hasattr(root_obj, "get_object"):
                    root_dict = root_obj.get_object()
                else:
                    root_dict = root_obj

                # Search for EmbeddedFiles in Names
                if isinstance(root_dict, dict) and "/Names" in root_dict:
                    names = root_dict["/Names"]
                    if hasattr(names, "get_object"):
                        names = names.get_object()
                    if isinstance(names, dict) and "/JavaScript" in names:
                        js_node = names["/JavaScript"]
                        if hasattr(js_node, "get_object"):
                            js_node = js_node.get_object()
                        javascript_snippets.append(str(js_node)[:1000])

        except (PdfReadError, Exception) as exc:
            logger.warning(f"Error parsing PDF with pypdf for '{self.filename}': {exc}")

        # Also search raw stream regex for JavaScript code blocks
        raw_js_matches = re.findall(r"/JS\s*\((.*?)\)", raw_text, re.DOTALL)
        for m in raw_js_matches:
            if m.strip():
                javascript_snippets.append(m.strip()[:1000])

        # If Javascript was found, carve it as a child artifact
        if javascript_snippets:
            combined_js = "\n// --- Carved PDF JS ---\n".join(javascript_snippets).encode("utf-8")
            self.extractable_children.append({
                "edge_type": "DECODED_BY_SCRIPT",
                "name": f"{self.filename}_extracted_js.js",
                "data": combined_js,
                "offset": 0,
                "entropy": calculate_entropy(combined_js),
                "source": "PDF Embedded JavaScript",
            })

        reasons: List[str] = []
        if suspicious_tags.get("/JavaScript", 0) > 0 or suspicious_tags.get("/JS", 0) > 0:
            reasons.append("Embedded JavaScript detected")
        if suspicious_tags.get("/OpenAction", 0) > 0:
            reasons.append("/OpenAction trigger detected (runs code automatically on document open)")
        if suspicious_tags.get("/Launch", 0) > 0:
            reasons.append("/Launch action detected (can execute external binary)")
        if suspicious_tags.get("/EmbeddedFiles", 0) > 0:
            reasons.append("/EmbeddedFiles present in PDF catalog")

        return {
            "format": "PDF",
            "is_encrypted": is_encrypted,
            "num_pages": num_pages,
            "suspicious_tags": suspicious_tags,
            "javascript_snippets_count": len(javascript_snippets),
            "javascript_snippets": javascript_snippets[:5],
            "heuristics": {
                "is_suspicious": bool(reasons),
                "reasons": reasons,
            },
            "extractable_children_count": len(self.extractable_children),
        }
