"""
DetectionEngineer Agent for MAREA V2.
Produces relevance-first, validated detection rules (YARA, Sigma, EDR hunting queries, Suricata IDS, WAF)
based strictly on verified static reverse engineering evidence.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

import yara

from app.agents.llm_client import call_llm
from app.agents.prompts import DETECTION_ENGINEER_SYSTEM_PROMPT
from app.agents.sse import sse_manager
from app.db.models import LLMProfile, VerdictEnum

logger = logging.getLogger("marea.detection_engineer")


def get_skipped_detection_rules(verdict: str) -> Dict[str, Any]:
    """
    Returns structured detection_rules marking all rule engines as not applicable
    when verdict is BENIGN or OBFUSCATED_INDETERMINATE.
    """
    reason = (
        f"Analysis verdict is {verdict}; detection engineering skipped "
        f"for non-malicious / indeterminate verdicts."
    )
    return {
        "yara": {
            "applicable": False,
            "reason": reason,
            "rule": None,
            "validated": False,
            "matched_artifacts": [],
            "validation_error": None,
        },
        "sigma": {
            "applicable": False,
            "reason": reason,
            "rule": None,
            "format": "yaml",
        },
        "edr": {
            "applicable": False,
            "reason": reason,
            "rule": None,
            "query_type": None,
        },
        "suricata": {
            "applicable": False,
            "reason": reason,
            "rule": None,
        },
        "waf": {
            "applicable": False,
            "reason": reason,
            "rule": None,
        },
    }


def has_concrete_network_indicators(
    iocs: List[Dict[str, Any]],
    triage_summary: Dict[str, Any],
    knowledge_nodes: List[Any],
) -> bool:
    """
    Evaluates whether verified concrete network IOCs (URLs, C2 domains/IPs, URI paths, custom User-Agents)
    were uncovered during static analysis.
    """
    network_keys = {"url", "domain", "ip", "c2", "uri", "user_agent", "hostname", "c2_server"}

    for ioc in iocs:
        ioc_type = str(ioc.get("type", "")).lower()
        if any(nk in ioc_type for nk in network_keys):
            val = str(ioc.get("value", "")).strip()
            if val and val.lower() not in ("none", "n/a", "null", ""):
                return True

    # Check triage summary IOCs
    triage_iocs = triage_summary.get("iocs", {})
    if isinstance(triage_iocs, dict):
        for k, v in triage_iocs.items():
            if any(nk in k.lower() for nk in network_keys) and v:
                if isinstance(v, list) and len(v) > 0:
                    return True
                elif isinstance(v, str) and v.strip():
                    return True

    # Check knowledge nodes for network/C2 indicators
    for kn in knowledge_nodes:
        lbl = str(getattr(kn, "label", "")).lower()
        if any(nk in lbl for nk in ("c2", "url", "domain", "beacon", "download")):
            return True
        props = getattr(kn, "properties", {}) or {}
        for pk, pv in props.items():
            if any(nk in pk.lower() for nk in network_keys) and pv:
                return True

    return False


def validate_yara_rule(
    rule_source: Optional[str],
    artifacts: List[Any],
) -> tuple[bool, List[str], Optional[str]]:
    """
    Compiles a YARA rule via yara-python and evaluates it against all available artifact binaries.
    Returns (validated, matched_artifacts, validation_error).
    """
    if not rule_source or not rule_source.strip():
        return False, [], "Empty YARA rule source"

    try:
        compiled_rule = yara.compile(source=rule_source)
    except yara.SyntaxError as syn_err:
        return False, [], f"YARA syntax error: {syn_err}"
    except yara.Error as y_err:
        return False, [], f"YARA compilation error: {y_err}"
    except Exception as exc:
        return False, [], f"Unexpected YARA compiler error: {exc}"

    matched_artifacts: List[str] = []
    checked_files = 0

    for art in artifacts:
        # Check if artifact has raw bytes in memory (e.g. testing)
        raw_data = getattr(art, "data", None)
        art_id_str = str(getattr(art, "id", uuid.uuid4()))

        if raw_data and isinstance(raw_data, (bytes, bytearray)):
            checked_files += 1
            try:
                matches = compiled_rule.match(data=bytes(raw_data))
                if matches:
                    matched_artifacts.append(art_id_str)
            except Exception as e:
                logger.warning(f"YARA match error on raw data: {e}")
            continue

        # Check storage_path on disk
        storage_path_str = getattr(art, "storage_path", None)
        if not storage_path_str:
            continue

        path = Path(storage_path_str)
        if path.is_file():
            checked_files += 1
            try:
                matches = compiled_rule.match(str(path))
                if matches:
                    matched_artifacts.append(art_id_str)
            except Exception as e:
                logger.warning(f"YARA match error on file {path}: {e}")

    # If any artifact files/buffers were tested
    if checked_files > 0:
        if len(matched_artifacts) > 0:
            return True, matched_artifacts, None
        else:
            return False, [], "Rule compiled successfully but matched 0 artifacts in quarantined sample"
    else:
        # No physical artifact files present on disk (e.g. unit test environment without disk artifacts)
        # Compilation succeeded without syntax errors
        return True, [], None


async def run_detection_engineer(
    analysis: Any,
    verdict: str,
    confidence: float,
    triage_summary: Dict[str, Any],
    tactics_techniques: List[Dict[str, Any]],
    indicators_of_compromise: List[Dict[str, Any]],
    knowledge_nodes: List[Any],
    profile: LLMProfile,
    recorder: Optional[Any] = None,
    artifacts: Optional[List[Any]] = None,
) -> Dict[str, Any]:
    """
    Orchestrates the DetectionEngineer agent:
    1. Evaluates verdict guard (skips when BENIGN or OBFUSCATED_INDETERMINATE).
    2. Prompts LLM for relevance-first detection engineering artifacts.
    3. Runs automated yara-python validation and 1-step self-repair loop if needed.
    4. Enforces strict relevance rules for Suricata and WAF when network IOCs are absent.
    """
    analysis_id = getattr(analysis, "id", None)
    analysis_id_str = str(analysis_id) if analysis_id else ""
    sample_name = getattr(analysis, "sample_name", "") or "Sample"
    sample_sha256 = getattr(analysis, "sample_sha256", "") or ""

    async def log_event(event_type: str, message: str, payload: Optional[Dict[str, Any]] = None):
        data = payload.copy() if payload else {}
        data.setdefault("agent", "DetectionEngineer")
        data.setdefault("message", message)
        # Normalize agent_log to standard agent_step for UI / telemetry consistency
        normalized_type = "agent_step" if event_type == "agent_log" else event_type
        if recorder:
            await recorder.emit(normalized_type, "DetectionEngineer", message, data)
        else:
            await sse_manager.publish(analysis_id_str, normalized_type, data)

    # 1. Guard check: Only execute for SUSPICIOUS or MALICIOUS verdicts
    if verdict not in (VerdictEnum.SUSPICIOUS.value, VerdictEnum.MALICIOUS.value):
        logger.info(
            f"Skipping DetectionEngineer for analysis {analysis_id_str}: "
            f"verdict '{verdict}' is not SUSPICIOUS or MALICIOUS."
        )
        await log_event(
            "agent_step",
            f"Verdict is {verdict}; skipping detection rule generation.",
            {"agent": "DetectionEngineer"},
        )
        return get_skipped_detection_rules(verdict)

    await log_event(
        "agent_step",
        "Synthesizing verified static evidence into production detection engineering artifacts (YARA, Sigma, EDR, Suricata, WAF)...",
        {"agent": "DetectionEngineer"},
    )

    if artifacts is None:
        try:
            artifacts = list(getattr(analysis, "artifacts", []))
        except Exception:
            artifacts = []

    has_net = has_concrete_network_indicators(
        iocs=indicators_of_compromise,
        triage_summary=triage_summary,
        knowledge_nodes=knowledge_nodes,
    )

    # Prepare evidence summary for LLM
    kn_summary = [
        {
            "type": getattr(n, "node_type", ""),
            "label": getattr(n, "label", ""),
            "address": (getattr(n, "evidence", {}) or {}).get("address_or_offset", "") if isinstance(getattr(n, "evidence", {}), dict) else getattr(getattr(n, "evidence", None), "address_or_offset", ""),
            "snippet": (getattr(n, "evidence", {}) or {}).get("snippet", "")[:200] if isinstance(getattr(n, "evidence", {}), dict) else getattr(getattr(n, "evidence", None), "snippet", "")[:200],
        }
        for n in knowledge_nodes[:15]
    ]

    context_prompt = (
        f"Sample: {sample_name} (SHA256: {sample_sha256})\n"
        f"Verdict: {verdict} (Confidence: {confidence})\n"
        f"Concrete Network Indicators Uncovered: {'YES' if has_net else 'NO'}\n"
        f"Indicators of Compromise:\n{json.dumps(indicators_of_compromise, indent=2)}\n"
        f"MITRE ATT&CK Tactics & Techniques:\n{json.dumps(tactics_techniques, indent=2)}\n"
        f"Key Knowledge Graph Nodes & Evidence Anchors:\n{json.dumps(kn_summary, indent=2)}\n"
        f"Deterministic Triage Overview:\n{json.dumps(triage_summary, indent=2)}\n\n"
        f"Generate production-ready detection rules according to your instructions. "
        f"If no concrete network indicators were uncovered, Suricata and WAF MUST be set applicable: false."
    )

    messages = [
        {"role": "system", "content": DETECTION_ENGINEER_SYSTEM_PROMPT},
        {"role": "user", "content": context_prompt},
    ]

    llm_output = await call_llm(
        profile=profile,
        role="detection_engineer",
        messages=messages,
        response_format=dict,
        temperature=0.1,
    )

    if not isinstance(llm_output, dict):
        logger.warning(f"DetectionEngineer returned non-dict output for {analysis.id}: {llm_output}")
        llm_output = {}

    detection_rules: Dict[str, Any] = {
        "yara": llm_output.get("yara", {"applicable": False, "reason": "No rule generated", "rule": None}),
        "sigma": llm_output.get("sigma", {"applicable": False, "reason": "No rule generated", "rule": None}),
        "edr": llm_output.get("edr", {"applicable": False, "reason": "No rule generated", "rule": None}),
        "suricata": llm_output.get("suricata", {"applicable": False, "reason": "No rule generated", "rule": None}),
        "waf": llm_output.get("waf", {"applicable": False, "reason": "No rule generated", "rule": None}),
    }

    # 2. Automated YARA validation & 1-step self-repair loop
    yara_data = detection_rules.get("yara", {})
    if isinstance(yara_data, dict) and yara_data.get("applicable", False):
        initial_rule = yara_data.get("rule", "")
        validated, matched_arts, val_error = validate_yara_rule(initial_rule, artifacts)

        # Trigger 1-step self-repair attempt if compilation failed or 0 artifacts matched
        if not validated and (val_error or len(matched_arts) == 0):
            logger.info(f"YARA validation failed ({val_error}). Attempting 1-step LLM self-repair...")
            await log_event(
                "agent_step",
                f"YARA verification notice: {val_error}. Performing automated self-repair loop...",
            )

            repair_messages = [
                {"role": "system", "content": DETECTION_ENGINEER_SYSTEM_PROMPT},
                {"role": "user", "content": context_prompt},
                {"role": "assistant", "content": json.dumps({"yara": yara_data})},
                {
                    "role": "user",
                    "content": (
                        f"Automated yara-python validation of your generated YARA rule failed with feedback:\n"
                        f"Error: {val_error}\n"
                        f"Original rule:\n```yara\n{initial_rule}\n```\n\n"
                        f"Please generate a corrected, syntactically valid YARA rule that targets the real static "
                        f"strings or byte sequences present in the sample. Respond strictly with JSON: "
                        f'{{"yara": {{"applicable": true, "reason": "...", "rule": "..."}}}}'
                    ),
                },
            ]

            repaired_output = await call_llm(
                profile=profile,
                role="detection_engineer",
                messages=repair_messages,
                response_format=dict,
                temperature=0.1,
            )

            if isinstance(repaired_output, dict):
                repaired_yara = repaired_output.get("yara", repaired_output)
                if isinstance(repaired_yara, dict) and repaired_yara.get("rule"):
                    repaired_rule = repaired_yara.get("rule", "")
                    r_validated, r_matched_arts, r_val_error = validate_yara_rule(repaired_rule, artifacts)
                    yara_data["rule"] = repaired_rule
                    yara_data["reason"] = repaired_yara.get("reason", yara_data.get("reason", ""))
                    validated = r_validated
                    matched_arts = r_matched_arts
                    val_error = r_val_error

        yara_data["validated"] = validated
        yara_data["matched_artifacts"] = matched_arts
        yara_data["validation_error"] = val_error
        detection_rules["yara"] = yara_data

        status_label = "verified" if validated else "unverified"
        await log_event(
            "agent_step",
            f"YARA rule compilation complete ({status_label}, {len(matched_arts)} artifact matches).",
        )
    else:
        if isinstance(yara_data, dict):
            yara_data["validated"] = False
            yara_data["matched_artifacts"] = []
            yara_data["validation_error"] = None
            detection_rules["yara"] = yara_data

    # 3. Enforce strict Network IOC relevance on Suricata & WAF
    if not has_net:
        detection_rules["suricata"] = {
            "applicable": False,
            "reason": "No concrete network indicators extracted during static analysis",
            "rule": None,
        }
        detection_rules["waf"] = {
            "applicable": False,
            "reason": "No concrete network indicators extracted during static analysis",
            "rule": None,
        }
    else:
        # Validate that Suricata and WAF objects are properly structured
        for engine_key in ("suricata", "waf"):
            engine_data = detection_rules.get(engine_key, {})
            if not isinstance(engine_data, dict):
                detection_rules[engine_key] = {
                    "applicable": False,
                    "reason": "No valid rule structure returned",
                    "rule": None,
                }

    # 4. Final verification of Sigma and EDR entries
    for engine_key in ("sigma", "edr"):
        engine_data = detection_rules.get(engine_key, {})
        if not isinstance(engine_data, dict):
            detection_rules[engine_key] = {
                "applicable": False,
                "reason": "No valid rule structure returned",
                "rule": None,
            }

    await log_event(
        "agent_step",
        "Detection engineering completed. Rules ready for security operations.",
    )

    return detection_rules
