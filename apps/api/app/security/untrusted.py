"""Log-to-LLM isolation (PRD 5.1): untrusted data only ever reaches the model inside delimiter tags."""

from __future__ import annotations

import json
from typing import Any

OPEN_TAG = "<untrusted_telemetry_data>"
CLOSE_TAG = "</untrusted_telemetry_data>"
MAX_FIELD_CHARS = 600
MAX_PAYLOAD_CHARS = 14_000


def _truncate(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) > MAX_FIELD_CHARS:
            return value[:MAX_FIELD_CHARS] + f"...[truncated {len(value) - MAX_FIELD_CHARS} chars]"
        return value
    if isinstance(value, dict):
        return {str(k): _truncate(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_truncate(v) for v in value]
    return value


def wrap_untrusted(data: Any) -> str:
    """Serialize data as JSON inside the untrusted tags.

    `<`, `>` and `&` are \\u-escaped so attacker-controlled text can never contain a literal
    closing tag and break out of the delimiter. The result is still valid JSON.
    """
    blob = json.dumps(_truncate(data), default=str, ensure_ascii=True, sort_keys=True)
    blob = blob.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    if len(blob) > MAX_PAYLOAD_CHARS:
        blob = json.dumps({"truncated_json_prefix": blob[:MAX_PAYLOAD_CHARS]})
        blob = blob.replace("<", "\\u003c").replace(">", "\\u003e")
    return f"{OPEN_TAG}\n{blob}\n{CLOSE_TAG}"
