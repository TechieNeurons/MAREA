"""
Signature and Capability Matching Engine for MAREA.
Runs YARA rule matching, structured string/IOC extraction (with FLOSS fallback),
and MITRE ATT&CK capability mapping via flare-capa API.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yara

from app.config import settings

logger = logging.getLogger("marea.triage.signatures")

# Regex for IPv4 (filtering out invalid octets)
IPV4_REGEX = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)

# Regex for URLs
URL_REGEX = re.compile(
    r"\bhttps?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+\b",
    re.IGNORECASE
)

# Regex for common domain names
DOMAIN_REGEX = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|co|me|online|site|app|dev|su|tk|ga|cf|gq)\b",
    re.IGNORECASE
)

DISALLOWED_DOMAIN_PREFIXES = (
    "system.",
    "microsoft.",
    "windows.",
    "internal.",
    "mono.",
    "android.",
    "java.",
    "newtonsoft.",
    "google.",
    "myapplication.",
    "interop.",
    "runtime.",
    "security.",
    "diagnostics.",
    "mscorlib.",
    "accessibility.",
    "custommarshalers.",
    "standard.",
)

DISALLOWED_FILE_EXTENSIONS = (
    ".dll",
    ".exe",
    ".pdb",
    ".config",
    ".json",
    ".xml",
    ".manifest",
    ".resources",
    ".txt",
    ".bin",
    ".dat",
    ".log",
    ".tmp",
)

DISALLOWED_NAMESPACES = {
    "system.io",
    "system.net",
    "system.core",
    "system.data",
    "system.drawing",
    "system.text",
    "system.security",
    "system.reflection",
    "system.diagnostics",
    "system.threading",
    "system.collections",
    "system.runtime",
    "system.componentmodel",
    "system.configuration",
    "system.windows",
    "microsoft.win32",
    "microsoft.csharp",
    "microsoft.visualbasic",
    "myapplication.app",
}


def is_valid_ioc_domain(domain: str) -> bool:
    """
    Validates whether a candidate domain string is a genuine external domain IOC
    or a benign .NET namespace / macOS bundle / code identifier.
    """
    d = domain.strip().lower()
    if not d or len(d) < 4 or len(d) > 253:
        return False
    if d in DISALLOWED_NAMESPACES:
        return False
    if any(d.startswith(pfx) for pfx in DISALLOWED_DOMAIN_PREFIXES):
        return False
    if any(d.endswith(ext) for ext in DISALLOWED_FILE_EXTENSIONS):
        return False

    parts = d.split(".")
    if len(parts) < 2:
        return False

    tld = parts[-1]
    if tld in ("app", "dev", "io", "net"):
        # For .app, .dev, .io, .net: if 2 parts and first part looks like a code class or common identifier, drop it
        if len(parts) == 2 and parts[0] in (
            "system", "io", "net", "app", "myapplication", "application", "test",
            "demo", "sample", "core", "drawing", "text", "security", "runtime"
        ):
            return False
        # If original token has PascalCase/TitleCase in both parts (e.g. MyApplication.app, System.IO), drop
        orig_parts = domain.strip().split(".")
        if len(orig_parts) == 2 and any(p[0].isupper() for p in orig_parts if p):
            return False

    # Disallow whitespace or punctuation characters
    if any(c in d for c in " /\\:\t\r\n'\"`{}()<>[]"):
        return False

    # Each label must be alphanumeric or hyphen
    for part in parts:
        if not part or part.startswith("-") or part.endswith("-"):
            return False
        if not all(c.isalnum() or c == "-" for c in part):
            return False

    return True

# Regex for Registry keys
REGISTRY_REGEX = re.compile(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)\\[a-zA-Z0-9_\\\-]+",
    re.IGNORECASE
)

# Suspicious CLI commands
SUSPICIOUS_COMMANDS_REGEX = re.compile(
    r"\b(?:powershell(?:\.exe)?|cmd\.exe|wscript(?:\.exe)?|cscript(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|regsvr32(?:\.exe)?|mshta(?:\.exe)?|rundll32(?:\.exe)?|curl(?:\.exe)?|wget)\b[^\r\n]{0,200}",
    re.IGNORECASE
)

# Base64 string candidate regex
BASE64_REGEX = re.compile(
    r"\b[A-Za-z0-9+/]{24,}={0,2}\b"
)


class SignatureEngine:
    """Manages compiled YARA rules, structured string extraction, and CAPA mapping."""

    def __init__(self, rules_dir: Optional[Path] = None):
        self.rules_dir = rules_dir or self._find_rules_dir()
        self._compiled_yara: Optional[yara.Rules] = None
        self._load_yara_rules()

    def _find_rules_dir(self) -> Path:
        """Finds active YARA rules directory with host/container fallback."""
        candidates = [
            settings.RULES_DIR,
            Path("/app/rules"),
            Path(__file__).resolve().parent.parent.parent / "rules",
        ]
        for p in candidates:
            if p.exists():
                return p
        return Path("/app/rules")

    def _load_yara_rules(self) -> None:
        """Compiles starter YARA rules."""
        yara_dir = self.rules_dir / "yara"
        file_map: Dict[str, str] = {}

        if yara_dir.exists():
            for rule_file in yara_dir.glob("*.yar"):
                file_map[rule_file.stem] = str(rule_file)

        if file_map:
            try:
                self._compiled_yara = yara.compile(filepaths=file_map)
                logger.info(f"Loaded {len(file_map)} YARA rule file(s) from {yara_dir}")
            except Exception as exc:
                logger.error(f"Failed to compile YARA rules from {yara_dir}: {exc}")
                self._compiled_yara = None
        else:
            logger.warning(f"No .yar rule files found in {yara_dir}; using in-memory default rules.")
            default_rule = """
            rule EICAR_Fallback {
                strings:
                    $eicar = "X5O!P%@AP[4\\\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
                condition:
                    $eicar
            }
            """
            try:
                self._compiled_yara = yara.compile(source=default_rule)
            except Exception as ex_def:
                logger.error(f"Failed to compile fallback YARA rule: {ex_def}")

    def match_yara(self, data: bytes) -> List[Dict[str, Any]]:
        """
        Runs compiled YARA rules against data buffer.
        Returns matched rules with metadata, tags, and string offset evidence.
        """
        if not self._compiled_yara or not data:
            return []

        findings: List[Dict[str, Any]] = []
        try:
            matches = self._compiled_yara.match(data=data)
            for m in matches:
                matched_strings: List[Dict[str, Any]] = []

                # Handle various yara-python string representation formats
                for s in m.strings:
                    if hasattr(s, "instances"):
                        for inst in s.instances:
                            matched_strings.append({
                                "identifier": getattr(s, "identifier", "$str"),
                                "offset": inst.offset,
                                "matched_snippet": inst.matched_data[:128].decode("latin1", errors="replace"),
                            })
                    elif isinstance(s, (tuple, list)) and len(s) >= 3:
                        offset, identifier, matched_data = s[0], s[1], s[2]
                        matched_strings.append({
                            "identifier": str(identifier),
                            "offset": int(offset),
                            "matched_snippet": matched_data[:128].decode("latin1", errors="replace"),
                        })

                findings.append({
                    "rule_name": m.rule,
                    "tags": list(m.tags),
                    "meta": dict(m.meta),
                    "strings_matched": matched_strings,
                })
        except Exception as exc:
            logger.error(f"Error during YARA matching: {exc}")

        return findings

    def extract_strings_and_iocs(self, data: bytes, max_strings: int = 500) -> Dict[str, Any]:
        """
        Performs high-speed deterministic extraction of ASCII and UTF-16LE strings,
        then regex extracts URLs, IPs, domains, Registry keys, commands, and base64.
        """
        if not data:
            return {
                "ascii_count": 0,
                "utf16_count": 0,
                "urls": [],
                "ips": [],
                "domains": [],
                "registry_keys": [],
                "suspicious_commands": [],
                "base64_blobs": [],
            }

        # 1. ASCII strings (min len 4)
        ascii_matches = re.findall(b"[\x20-\x7e]{4,}", data)
        ascii_strings = [s.decode("latin1") for s in ascii_matches]

        # 2. UTF-16LE strings (min len 4 chars = 8 bytes)
        utf16_matches = re.findall(b"(?:[\x20-\x7e]\x00){4,}", data)
        utf16_strings = []
        for m in utf16_matches:
            try:
                utf16_strings.append(m.decode("utf-16le", errors="ignore"))
            except Exception:
                pass

        all_strings = ascii_strings + utf16_strings

        # 3. Regular expression extraction
        urls = set()
        ips = set()
        domains = set()
        registry_keys = set()
        suspicious_commands = set()
        base64_blobs = set()

        # Combine text for faster multi-pattern scanning
        joined_text = "\n".join(all_strings)

        for u in URL_REGEX.findall(joined_text):
            urls.add(u)

        for ip in IPV4_REGEX.findall(joined_text):
            if not ip.startswith(("0.", "127.", "255.")) and not ip.endswith(".0.0"):
                ips.add(ip)

        for d in DOMAIN_REGEX.findall(joined_text):
            if is_valid_ioc_domain(d):
                domains.add(d)

        for reg in REGISTRY_REGEX.findall(joined_text):
            registry_keys.add(reg)

        for cmd in SUSPICIOUS_COMMANDS_REGEX.findall(joined_text):
            suspicious_commands.add(cmd.strip())

        for b64 in BASE64_REGEX.findall(joined_text):
            if len(b64) <= 512:  # Cap length for storage
                base64_blobs.add(b64)

        return {
            "ascii_count": len(ascii_strings),
            "utf16_count": len(utf16_strings),
            "urls": sorted(list(urls))[:50],
            "ips": sorted(list(ips))[:50],
            "domains": sorted(list(domains))[:50],
            "registry_keys": sorted(list(registry_keys))[:30],
            "suspicious_commands": sorted(list(suspicious_commands))[:30],
            "base64_blobs": sorted(list(base64_blobs))[:20],
            "interesting_strings": all_strings[:max_strings],
        }

    def analyze_capa(self, file_path: str) -> List[Dict[str, Any]]:
        """
        Invokes flare-capa capability extraction if available.
        Handles missing rule directories, missing dependencies, or parsing failures gracefully.
        """
        capabilities: List[Dict[str, Any]] = []

        try:
            import capa.main
            import capa.rules

            capa_rules_path = self.rules_dir / "capa"
            if not capa_rules_path.exists() or not any(capa_rules_path.glob("*.yar*")):
                # Rule database not downloaded or present; return empty without crashing
                logger.debug(f"CAPA rules directory '{capa_rules_path}' not present; skipping capa.")
                return capabilities

            rules = capa.rules.RuleSet(capa.rules.get_rules([capa_rules_path]))
            extractor = capa.main.get_extractor(
                file_path,
                capa.main.BACKEND_VIVISECT,
                capa.main.SIGPATHS_DEFAULT,
                False,
                disable_progress=True,
            )
            capabilities_doc, _ = capa.main.find_capabilities(rules, extractor, disable_progress=True)

            for rule_name, matches in capabilities_doc.items():
                rule = rules[rule_name]
                attck = rule.meta.get("att&ck", [])
                mbc = rule.meta.get("mbc", [])
                capabilities.append({
                    "name": rule_name,
                    "namespace": rule.meta.get("namespace", ""),
                    "scope": str(rule.meta.get("scope", "")),
                    "attck": attck,
                    "mbc": mbc,
                    "matches_count": len(matches),
                })
        except ImportError:
            logger.debug("flare-capa not importable; skipping CAPA capabilities.")
        except Exception as exc:
            logger.debug(f"CAPA analysis skipped or failed gracefully on '{file_path}': {exc}")

        return capabilities


signature_engine = SignatureEngine()
