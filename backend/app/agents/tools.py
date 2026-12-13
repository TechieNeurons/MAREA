"""
Tool Definitions and OpenAI-Compatible JSON Schemas for MAREA Agent Tools.
"""

from typing import Any, Dict, List

# Tool definitions for GhidraWorker
GHIDRA_TOOLS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "decompile_function",
            "description": "Decompiles a function at a specific virtual address (e.g. 0x00401000) or symbol name to C pseudocode.",
            "parameters": {
                "type": "object",
                "properties": {
                    "address_or_name": {
                        "type": "string",
                        "description": "Virtual address (hex) or function symbol name."
                    }
                },
                "required": ["address_or_name"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "get_xrefs",
            "description": "Retrieves all cross-references (XREFs) to or from a specific virtual address or symbol.",
            "parameters": {
                "type": "object",
                "properties": {
                    "address": {
                        "type": "string",
                        "description": "Virtual address (hex) to inspect for incoming and outgoing XREFs."
                    }
                },
                "required": ["address"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "read_bytes",
            "description": "Reads a slice of raw bytes or strings from a specific virtual address or file offset.",
            "parameters": {
                "type": "object",
                "properties": {
                    "address_or_offset": {
                        "type": "string",
                        "description": "Virtual address (hex) or file offset."
                    },
                    "length": {
                        "type": "integer",
                        "description": "Number of bytes to read."
                    }
                },
                "required": ["address_or_offset", "length"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "list_functions",
            "description": "Enumerates all discovered functions in the binary.",
            "parameters": {
                "type": "object",
                "properties": {
                    "skip_thunks": {
                        "type": "boolean",
                        "description": "Whether to skip thunk/trampoline functions (default: true).",
                        "default": True
                    }
                }
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "add_knowledge_node",
            "description": "Anchors a verified finding into the Knowledge Graph. Every finding MUST include an EvidenceAnchor.",
            "parameters": {
                "type": "object",
                "properties": {
                    "node_type": {
                        "type": "string",
                        "enum": ["Function", "GlobalVariable", "Capability", "CryptoRoutine", "AntiAnalysis", "IOC"],
                        "description": "Type of knowledge node."
                    },
                    "label": {
                        "type": "string",
                        "description": "Human-readable label or identifier for the finding."
                    },
                    "address_or_offset": {
                        "type": "string",
                        "description": "Hexadecimal address or file offset where the evidence exists."
                    },
                    "snippet": {
                        "type": "string",
                        "description": "Decompiled C code, disassembly slice, or raw hex snippet proving the finding."
                    },
                    "description": {
                        "type": "string",
                        "description": "Technical description of why this snippet confirms the finding."
                    },
                    "properties": {
                        "type": "object",
                        "description": "Arbitrary key-value properties describing the finding."
                    }
                },
                "required": ["node_type", "label", "address_or_offset", "snippet"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "add_annotation",
            "description": "Queues a Ghidra annotation to be applied to the Ghidra database before .gzf export.",
            "parameters": {
                "type": "object",
                "properties": {
                    "annotation_type": {
                        "type": "string",
                        "enum": ["RENAME_FUNCTION", "RENAME_GLOBAL", "RETYPE_POINTER", "PLATE_COMMENT", "EOL_COMMENT"],
                        "description": "Type of Ghidra annotation."
                    },
                    "address": {
                        "type": "string",
                        "description": "Target hexadecimal address in Ghidra."
                    },
                    "target_name": {
                        "type": "string",
                        "description": "New symbol name for functions or globals."
                    },
                    "target_type": {
                        "type": "string",
                        "description": "C data type when retyping pointers (e.g. 'HMODULE', 'FARPROC')."
                    },
                    "comment_text": {
                        "type": "string",
                        "description": "Comment text for PLATE_COMMENT or EOL_COMMENT."
                    }
                },
                "required": ["annotation_type", "address"]
            }
        }
    }
]

# Tool definitions for TransformWorker
TRANSFORM_TOOLS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "execute_python_script",
            "description": "Executes a Python deobfuscation or decryption script in an isolated Docker sandbox with --network none. The system automatically extracts the target byte slice from the binary and mounts it at /in/slice.bin. Write decoded/unpacked output to /out/decoded.bin, and print decoded strings/keys to stdout.",
            "parameters": {
                "type": "object",
                "properties": {
                    "script_code": {
                        "type": "string",
                        "description": "Self-contained Python script to decrypt/decode target bytes from /in/slice.bin and write payload to /out/decoded.bin."
                    },
                    "offset": {
                        "type": "string",
                        "description": "File offset or virtual address (hex string e.g. '0x1e00' or '0x140003000', or integer) where the target byte slice starts (default: '0').",
                        "default": "0"
                    },
                    "length": {
                        "type": "integer",
                        "description": "Number of bytes to extract into /in/slice.bin (or omit to extract from offset to EOF)."
                    }
                },
                "required": ["script_code"]
            }
        }
    }
]
