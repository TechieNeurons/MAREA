"""
Headless PyGhidra Engine Endpoints.
Exposes atomic reverse-engineering operations for a quarantined binary.
"""

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from fastapi import APIRouter, HTTPException, status
import pyghidra

logger = logging.getLogger("ghidra_worker")
router = APIRouter()

QUARANTINE_DIR = Path(os.environ.get("QUARANTINE_DIR", "/app/quarantine"))

class AnalyzeRequest(BaseModel):
    sha256: str
    analysis_id: str
    artifact_index: int

class FunctionListRequest(AnalyzeRequest):
    skip_thunks: bool = True

class DecompileRequest(AnalyzeRequest):
    address: str

class XrefsRequest(AnalyzeRequest):
    address: str

class ReadBytesRequest(AnalyzeRequest):
    address_or_offset: str
    size: int

class AnnotationItem(BaseModel):
    type: str  # RENAME_FUNCTION, RENAME_GLOBAL, RETYPE_POINTER, PLATE_COMMENT, EOL_COMMENT
    address: str
    value: str

class AnnotateExportRequest(AnalyzeRequest):
    annotations: List[AnnotationItem]


def resolve_quarantine_file(sha256: str, max_wait_sec: float = 2.0) -> Path:
    """Resolves quarantined binary path, waiting briefly if volume sync is pending."""
    import time
    file_path = QUARANTINE_DIR / f"{sha256}.bin"
    if file_path.exists():
        return file_path

    deadline = time.time() + max_wait_sec
    while time.time() < deadline:
        time.sleep(0.2)
        if file_path.exists():
            return file_path

    raise HTTPException(status.HTTP_404_NOT_FOUND, f"File {sha256}.bin not found")


def get_ghidra_program(sha256: str):
    """
    Analyzes the binary headlessly using pyghidra and returns the current program.
    Note: For production, we should cache analyzed projects, but for this prototype 
    we perform one-shot analysis.
    """
    file_path = resolve_quarantine_file(sha256)
        
    try:
        from pyghidra.launcher import PyGhidraLauncher
        launcher = PyGhidraLauncher()
        launcher.add_script_args(str(file_path))
        # Headless analyzer context
        # (This is a simplified pyghidra context. Real pyghidra scripts typically run inside `pyghidra.run_script`)
        # Here we use the open_program context manager if available.
        # pyghidra.open_program(str(file_path)) automatically analyzes.
    except Exception as e:
        logger.error(f"Failed to analyze {sha256}: {e}")
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, f"Ghidra analysis failed: {e}")

# Note: The exact pyghidra API in python involves:
# with pyghidra.open_program(binary_path) as flat_api:
#    program = flat_api.getCurrentProgram()
# We will use this context manager for each endpoint.

@router.post("/list-functions")
def list_functions(req: FunctionListRequest):
    file_path = resolve_quarantine_file(req.sha256)

    funcs = []
    try:
        with pyghidra.open_program(str(file_path)) as flat_api:
            fm = flat_api.getCurrentProgram().getFunctionManager()
            for f in fm.getFunctions(True): # forward iter
                if req.skip_thunks and f.isThunk():
                    continue
                
                funcs.append({
                    "address": f.getEntryPoint().toString(),
                    "name": f.getName(),
                    "is_thunk": f.isThunk(),
                    "size": f.getBody().getNumAddresses()
                })
        
        funcs.sort(key=lambda x: (x["is_thunk"], x["address"]))
    except Exception as e:
        logger.error(f"Error listing functions: {e}")
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, str(e))
        
    return {"functions": funcs[:100]} # Limit to 100 for brevity

def get_address_from_string(program, addr_str: str):
    addr_str = str(addr_str).strip()
    addr_factory = program.getAddressFactory()

    # 1. Try stripping 0x/0X prefix
    clean_hex = addr_str[2:] if addr_str.lower().startswith("0x") else addr_str
    try:
        addr = addr_factory.getAddress(clean_hex)
        if addr:
            return addr
    except Exception:
        pass

    # 2. Try raw address string
    try:
        addr = addr_factory.getAddress(addr_str)
        if addr:
            return addr
    except Exception:
        pass

    # 3. Try symbol table
    symbols = program.getSymbolTable().getSymbols(addr_str)
    for s in symbols:
        return s.getAddress()

    # 4. If name starts with FUN_XXXXX, try resolving the hex address part
    if addr_str.upper().startswith("FUN_"):
        try:
            hex_part = addr_str[4:]
            addr = addr_factory.getAddress(hex_part)
            if addr:
                return addr
        except Exception:
            pass

    # 5. Search function manager by name
    fm = program.getFunctionManager()
    for f in fm.getFunctions(True):
        if f.getName() == addr_str:
            return f.getEntryPoint()

    return None

@router.post("/decompile")
def decompile_function(req: DecompileRequest):
    file_path = QUARANTINE_DIR / f"{req.sha256}.bin"
    if not file_path.exists():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found")

    try:
        with pyghidra.open_program(str(file_path)) as flat_api:
            program = flat_api.getCurrentProgram()
            addr = get_address_from_string(program, req.address)
            if not addr:
                raise HTTPException(status.HTTP_404_NOT_FOUND, f"Could not resolve address or symbol {req.address}")

            fm = program.getFunctionManager()
            func = fm.getFunctionAt(addr)
            if not func:
                func = fm.getFunctionContaining(addr)

            if not func:
                raise HTTPException(status.HTTP_404_NOT_FOUND, f"No function at {req.address}")

            from ghidra.app.decompiler import DecompInterface
            ifc = DecompInterface()
            ifc.openProgram(program)
            res = ifc.decompileFunction(func, 30, flat_api.getMonitor())

            c_code = ""
            if res.decompileCompleted():
                decomp_fn = res.getDecompiledFunction()
                if decomp_fn:
                    c_code = decomp_fn.getC()

            # Disassemble instructions
            instructions = []
            try:
                listing = program.getListing()
                for inst in listing.getInstructions(func.getBody(), True):
                    instructions.append(f"{inst.getAddress().toString()}: {inst.toString()}")
                    if len(instructions) >= 100:
                        break
            except Exception:
                pass
            disasm_text = "\n".join(instructions)

            return {
                "address": func.getEntryPoint().toString(),
                "name": func.getName(),
                "c_code": c_code,
                "decompiled_c": c_code,
                "pseudocode": c_code,
                "disassembly": disasm_text
            }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error decompiling: {e}")
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, str(e))

@router.post("/xrefs")
def get_xrefs(req: XrefsRequest):
    file_path = QUARANTINE_DIR / f"{req.sha256}.bin"
    if not file_path.exists():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found")

    try:
        with pyghidra.open_program(str(file_path)) as flat_api:
            program = flat_api.getCurrentProgram()
            addr = get_address_from_string(program, req.address)
            if not addr:
                raise HTTPException(status.HTTP_404_NOT_FOUND, f"Could not resolve address or symbol {req.address}")
            
            rm = program.getReferenceManager()
            
            refs_to = []
            for ref in rm.getReferencesTo(addr):
                refs_to.append({
                    "from": ref.getFromAddress().toString(),
                    "to": ref.getToAddress().toString(),
                    "type": ref.getReferenceType().getName()
                })
                
            refs_from = []
            for ref in rm.getReferencesFrom(addr):
                refs_from.append({
                    "from": ref.getFromAddress().toString(),
                    "to": ref.getToAddress().toString(),
                    "type": ref.getReferenceType().getName()
                })
                
            return {
                "address": req.address,
                "references_to": refs_to[:100],
                "references_from": refs_from[:100]
            }
    except Exception as e:
        logger.error(f"Error getting xrefs: {e}")
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, str(e))

@router.post("/read-bytes")
def read_bytes(req: ReadBytesRequest):
    file_path = QUARANTINE_DIR / f"{req.sha256}.bin"
    if not file_path.exists():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found")

    target = req.address_or_offset.strip()

    if target.lower().startswith(("file:", "offset:")):
        raw_offset_str = target.split(":", 1)[1]
        offset = int(raw_offset_str, 16) if raw_offset_str.startswith("0x") else int(raw_offset_str)
        with open(file_path, "rb") as f:
            f.seek(offset)
            data = f.read(req.size)
        return {"hex": data.hex(), "offset": hex(offset)}

    try:
        with pyghidra.open_program(str(file_path)) as flat_api:
            program = flat_api.getCurrentProgram()
            addr = get_address_from_string(program, target)
            
            if addr:
                try:
                    mem = program.getMemory()
                    data = bytearray(req.size)
                    bytes_read = mem.getBytes(addr, data)
                    raw_bytes = bytes(data[:bytes_read])
                    ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in raw_bytes)
                    return {
                        "hex": raw_bytes.hex(),
                        "ascii": ascii_repr,
                        "address": addr.toString(),
                        "size": bytes_read
                    }
                except Exception as mem_err:
                    logger.warning(f"Memory read error at {addr}: {mem_err}")

            offset = int(target, 16) if target.startswith("0x") else int(target)
            with open(file_path, "rb") as f:
                f.seek(offset)
                data = f.read(req.size)
            ascii_repr = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
            return {"hex": data.hex(), "ascii": ascii_repr, "offset": hex(offset)}
    except Exception as e:
        logger.error(f"Error reading bytes: {e}")
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, str(e))

@router.post("/annotate-and-export")
def annotate_and_export(req: AnnotateExportRequest):
    file_path = QUARANTINE_DIR / f"{req.sha256}.bin"
    if not file_path.exists():
        raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found")

    exports_dir = QUARANTINE_DIR / "exports"
    exports_dir.mkdir(exist_ok=True)
    out_path = exports_dir / f"{req.analysis_id}_{req.artifact_index}.gzf"

    try:
        from ghidra.program.model.symbol import SourceType
        from ghidra.program.model.listing import CodeUnit
        from java.io import File

        with pyghidra.open_program(str(file_path)) as flat_api:
            program = flat_api.getCurrentProgram()
            
            # Start transaction
            tx_id = program.startTransaction("MAREA Auto-Annotations")
            
            try:
                for ann in req.annotations:
                    addr = program.getAddressFactory().getAddress(ann.address)
                    if not addr:
                        continue
                        
                    if ann.type == "RENAME_FUNCTION":
                        func = program.getFunctionManager().getFunctionAt(addr)
                        if func:
                            func.setName(ann.value, SourceType.USER_DEFINED)
                    elif ann.type == "RENAME_GLOBAL":
                        sym_table = program.getSymbolTable()
                        sym_table.createLabel(addr, ann.value, SourceType.USER_DEFINED)
                    elif ann.type == "EOL_COMMENT":
                        program.getListing().setComment(addr, CodeUnit.EOL_COMMENT, ann.value)
                    elif ann.type == "PLATE_COMMENT":
                        program.getListing().setComment(addr, CodeUnit.PLATE_COMMENT, ann.value)
                        
                program.endTransaction(tx_id, True)
            except Exception as e:
                program.endTransaction(tx_id, False)
                raise e
            
            # Pack file
            domain_file = program.getDomainFile()
            if domain_file:
                # We save to a temporary project and export, or use SaveState
                # In headless, domainFile.packFile(File(out_path), None) creates the .gzf
                domain_file.packFile(File(str(out_path)), None)
            else:
                # Since open_program creates a temporary non-domain program, we can't pack it this way.
                # As a fallback for this prototype, we simulate the gzf export or use an exporter.
                from ghidra.app.util.exporter import GzfExporter
                from ghidra.util.task import TaskMonitor
                exporter = GzfExporter()
                exporter.export(File(str(out_path)), program, None, TaskMonitor.DUMMY)
                
            return {"gzf_path": str(out_path)}
            
    except Exception as e:
        logger.error(f"Error annotating/exporting: {e}")
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, str(e))
