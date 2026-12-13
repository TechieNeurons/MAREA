"""
LiteLLM Client & Model Router for MAREA Multi-Agent Architecture.
Communicates with the LiteLLM Proxy gateway over async HTTP, enforces structured JSON,
and automatically repairs malformed LLM responses.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Dict, List, Optional, Type, TypeVar, Union
from uuid import UUID

import httpx
from pydantic import BaseModel, ValidationError

from app.config import settings
from app.db.models import LLMProfile

logger = logging.getLogger("marea.agents.llm_client")

T = TypeVar("T", bound=BaseModel)


class LLMClientError(Exception):
    """Raised when communication with LiteLLM proxy fails or max retries are exceeded."""
    pass


class LLMMessage:
    """Represents a standard response message from an LLM."""

    def __init__(
        self,
        role: str = "assistant",
        content: Optional[str] = None,
        tool_calls: Optional[List[Dict[str, Any]]] = None,
        raw_response: Optional[Dict[str, Any]] = None,
    ):
        self.role = role
        self.content = content or ""
        self.tool_calls = tool_calls or []
        self.raw_response = raw_response or {}

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"role": self.role, "content": self.content}
        if self.tool_calls:
            d["tool_calls"] = self.tool_calls
        return d


def get_model_for_profile_and_role(profile: Union[LLMProfile, str], role: str) -> str:
    """
    Routes agent tasks to appropriate LiteLLM proxy aliases based on analysis profile and agent role.
    Matches aliases configured in infra/litellm/config.yaml.
    """
    prof = profile.value if isinstance(profile, LLMProfile) else str(profile).lower()
    role_norm = role.strip().lower()

    if prof == "local":
        if role_norm in ("worker", "transform"):
            return "marea-local-fast"
        return "marea-local"
    elif prof == "claude":
        if role_norm in ("worker", "transform"):
            return "marea-claude-fast"
        return "marea-claude"
    elif prof == "gemini":
        if role_norm in ("worker", "transform"):
            return "marea-gemini"
        return "marea-gemini-pro"

    # Default fallback to role-based alias
    return f"marea-role-{role_norm}"


def repair_and_parse_json(raw_text: str) -> Any:
    """
    Repairs common LLM JSON formatting anomalies:
    - Markdown code fences (```json ... ``` or ``` ... ```)
    - Preamble or postamble conversational text
    - Trailing commas before closing braces/brackets
    - Escaped newlines and control characters
    """
    cleaned = raw_text.strip()

    # 1. Strip markdown fences if present
    code_block_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", cleaned, re.IGNORECASE)
    if code_block_match:
        cleaned = code_block_match.group(1).strip()

    # 2. Extract outermost JSON object or array if surrounded by chatter
    first_brace = cleaned.find("{")
    first_bracket = cleaned.find("[")
    
    if first_brace != -1 and (first_bracket == -1 or first_brace < first_bracket):
        last_brace = cleaned.rfind("}")
        if last_brace != -1 and last_brace > first_brace:
            cleaned = cleaned[first_brace : last_brace + 1]
    elif first_bracket != -1:
        last_bracket = cleaned.rfind("]")
        if last_bracket != -1 and last_bracket > first_bracket:
            cleaned = cleaned[first_bracket : last_bracket + 1]

    # 3. Direct attempt with strict=False to handle literal newlines/control characters
    try:
        return json.loads(cleaned, strict=False)
    except json.JSONDecodeError:
        pass

    # 4. Remove trailing commas before closing braces/brackets
    repaired = re.sub(r",\s*([}\]])", r"\1", cleaned)
    try:
        return json.loads(repaired, strict=False)
    except json.JSONDecodeError:
        pass

    # 5. Fix common single-quote JSON (if double quotes not present inside strings)
    try:
        single_quote_repaired = repaired.replace("'", '"')
        return json.loads(single_quote_repaired, strict=False)
    except Exception:
        pass

    # Re-raise with original cleaned string for context
    return json.loads(cleaned, strict=False)


async def call_llm(
    profile: Union[LLMProfile, str],
    role: str,
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
    response_format: Optional[Union[Type[T], Dict[str, Any]]] = None,
    temperature: float = 0.1,
    max_retries: int = 3,
    api_base: Optional[str] = None,
) -> Any:
    """
    Executes an asynchronous request against the LiteLLM proxy with automatic JSON repair and retry.
    """
    model_name = get_model_for_profile_and_role(profile, role)
    base_url = (api_base or settings.LITELLM_URL).rstrip("/")
    endpoint = f"{base_url}/chat/completions"

    headers = {
        "Authorization": f"Bearer {settings.LITELLM_MASTER_KEY}",
        "Content-Type": "application/json",
    }

    conversation = [dict(m) for m in messages]

    for attempt in range(1, max_retries + 1):
        payload: Dict[str, Any] = {
            "model": model_name,
            "messages": conversation,
            "temperature": temperature,
        }

        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        if response_format:
            payload["response_format"] = {"type": "json_object"}

        try:
            async with httpx.AsyncClient(timeout=float(settings.LITELLM_TIMEOUT_SECONDS)) as client:
                res = await client.post(endpoint, headers=headers, json=payload)
                res.raise_for_status()
                data = res.json()

            choice = data.get("choices", [{}])[0]
            msg_dict = choice.get("message", {})
            raw_content = msg_dict.get("content") or ""
            tool_calls = msg_dict.get("tool_calls", [])

            # If response format requested, parse and validate
            if response_format:
                try:
                    parsed_json = repair_and_parse_json(raw_content)

                    if isinstance(response_format, type) and issubclass(response_format, BaseModel):
                        return response_format.model_validate(parsed_json)
                    return parsed_json

                except (json.JSONDecodeError, ValidationError) as parse_err:
                    logger.warning(
                        f"Attempt {attempt}/{max_retries}: Failed to parse/validate LLM response as JSON: {parse_err}"
                    )
                    if attempt == max_retries:
                        raise LLMClientError(
                            f"LLM failed to produce valid structured JSON after {max_retries} attempts: {parse_err}"
                        ) from parse_err

                    # Feed back error to model for self-correction
                    conversation.append({"role": "assistant", "content": raw_content})
                    conversation.append({
                        "role": "user",
                        "content": (
                            f"Your previous response was not valid JSON conforming to the requested schema. "
                            f"Error details: {parse_err}. "
                            f"Please provide ONLY the raw, valid JSON object with no markdown fences or chatter."
                        ),
                    })
                    continue

            return LLMMessage(
                role=msg_dict.get("role", "assistant"),
                content=raw_content,
                tool_calls=tool_calls,
                raw_response=data,
            )

        except httpx.HTTPError as http_err:
            logger.error(f"HTTP error communicating with LiteLLM proxy (attempt {attempt}/{max_retries}): {http_err}")
            if attempt == max_retries:
                raise LLMClientError(f"LiteLLM HTTP error: {http_err}") from http_err
        except LLMClientError:
            raise
        except Exception as exc:
            logger.error(f"Unexpected error in call_llm (attempt {attempt}/{max_retries}): {exc}")
            if attempt == max_retries:
                raise LLMClientError(f"LiteLLM unexpected error: {exc}") from exc

    raise LLMClientError(f"Failed to obtain valid LLM response after {max_retries} retries")
