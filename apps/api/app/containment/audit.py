"""Append-only, hash-chained audit trail for response actions (CLAUDE.md rule 9, PRD 3.5).

Each row's hash covers the previous row's hash for the same action, so editing or deleting any
historical row breaks the chain (the DB trigger already forbids UPDATE/DELETE; this makes tampering
by a privileged operator detectable too).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any, Protocol


class _Executor(Protocol):
    async def fetchval(self, query: str, *args: Any) -> Any: ...
    async def execute(self, query: str, *args: Any) -> Any: ...


def _canonical(prev_hash: str | None, row: dict[str, Any]) -> str:
    payload = json.dumps(row, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(((prev_hash or "") + "\x1f" + payload).encode("utf-8")).hexdigest()


def _row_fields(
    action_id: uuid.UUID, incident_id: uuid.UUID, actor_user_id: uuid.UUID | None,
    actor_email: str | None, event: str, detail: dict[str, Any], created_at: datetime,
) -> dict[str, Any]:
    return {
        "action_id": str(action_id), "incident_id": str(incident_id),
        "actor_user_id": str(actor_user_id) if actor_user_id else None, "actor_email": actor_email,
        "event": event, "detail": detail, "created_at": created_at.astimezone(UTC).isoformat(),
    }


async def append_audit(
    conn: _Executor,
    action_id: uuid.UUID,
    incident_id: uuid.UUID,
    event: str,
    *,
    actor_user_id: uuid.UUID | None = None,
    actor_email: str | None = None,
    detail: dict[str, Any] | None = None,
) -> str:
    """Insert one audit row; returns its hash. Call while holding the action's row lock."""
    detail = detail or {}
    prev = await conn.fetchval(
        "SELECT row_hash FROM response_action_audit WHERE action_id = $1 "
        "ORDER BY created_at DESC, id DESC LIMIT 1", action_id)
    now = datetime.now(UTC)  # microsecond precision survives the timestamptz round trip
    row = _row_fields(action_id, incident_id, actor_user_id, actor_email, event, detail, now)
    digest = _canonical(prev, row)
    await conn.execute(
        "INSERT INTO response_action_audit (action_id, incident_id, actor_user_id, actor_email, event, "
        "detail, prev_hash, row_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        action_id, incident_id, actor_user_id, actor_email, event, detail, prev, digest, now)
    return digest


def verify_chain(rows: list[dict[str, Any]]) -> bool:
    """Recompute every hash for one action's rows (oldest first). True only if nothing was altered."""
    prev: str | None = None
    for r in rows:
        if r["prev_hash"] != prev:
            return False
        fields = _row_fields(r["action_id"], r["incident_id"], r["actor_user_id"], r["actor_email"],
                             r["event"], r["detail"], r["created_at"])
        if _canonical(prev, fields) != r["row_hash"]:
            return False
        prev = r["row_hash"]
    return True
