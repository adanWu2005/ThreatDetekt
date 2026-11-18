"""Containment service: the only code allowed to execute response actions (CLAUDE.md rule 5, 9).

Invariants:
  * Executes only rows that a SOC human approved through the API (status PENDING_APPROVAL -> approve).
  * Re-validates everything at execution time (protected-infrastructure list, target belongs to the
    incident, label opt-in for containers), because the row may have been written long ago.
  * One transaction holds the action row lock (NOWAIT) for the whole operation, so concurrent
    approvals can never execute an action twice.
  * Every state change appends a hash-chained audit row (actor, time, external reference ID).
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

import asyncpg
import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from app.auth.deps import SocUser
from app.config import MissingConfigError, Settings
from app.containment.audit import append_audit
from app.containment.cloudflare import ALLOWED_MODES, CloudflareClient, CloudflareError
from app.containment.docker_ops import (
    DockerError,
    IsolationRefused,
    isolate_container,
    restore_container,
)
from app.containment.notify import NotificationError, send_escalation
from app.security.protected import parse_ip_list, protected_reason
from app.security.validators import HOSTNAME_RE

if TYPE_CHECKING:  # pool.acquire() yields a proxy, which is generic only in the stubs
    Conn = asyncpg.pool.PoolConnectionProxy[asyncpg.Record]

log = logging.getLogger("soc.containment")

_ACTION_COLUMNS = (
    "id, incident_id, action_type, action_parameters, rationale, status::text AS status, "
    "external_reference_id, execution_result, failure_reason, approved_by, executed_at, created_at, "
    "rejected_by, rejected_at, rolled_back_by, rolled_back_at"
)
REVERSIBLE = frozenset({"BLOCK_IP_CLOUDFLARE_WAF", "ISOLATE_DOCKER_CONTAINER"})


class ActionError(Exception):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class BlockParams(BaseModel):
    model_config = ConfigDict(extra="ignore")
    ip: str
    mode: Literal["block", "managed_challenge", "challenge", "js_challenge"] = "block"


class IsolateParams(BaseModel):
    model_config = ConfigDict(extra="ignore")
    container: str


@dataclass
class ContainmentDeps:
    settings: Settings
    pool: asyncpg.Pool[asyncpg.Record]
    http: httpx.AsyncClient


async def _lock_action(conn: Conn, action_id: uuid.UUID) -> asyncpg.Record:
    try:
        row = await conn.fetchrow(
            f"SELECT {_ACTION_COLUMNS} FROM response_actions WHERE id = $1 FOR UPDATE NOWAIT",  # noqa: S608
            action_id)
    except asyncpg.LockNotAvailableError:
        raise ActionError(409, "Another operation on this action is in progress") from None
    if row is None:
        raise ActionError(404, "Action not found")
    return row


async def _target_belongs_to_incident(
    conn: Conn, incident_id: uuid.UUID, *, ip: str | None = None,
    host: str | None = None,
) -> bool:
    if ip is not None:
        return bool(await conn.fetchval(
            "SELECT EXISTS (SELECT 1 FROM security_logs WHERE incident_id = $1 AND source_ip = $2::inet) "
            "OR EXISTS (SELECT 1 FROM incidents WHERE id = $1 AND primary_ioc = $3)",
            incident_id, ip, ip))
    return bool(await conn.fetchval(
        "SELECT EXISTS (SELECT 1 FROM security_logs WHERE incident_id = $1 AND target_host = $2) "
        "OR EXISTS (SELECT 1 FROM incidents WHERE id = $1 AND target_asset = $2)", incident_id, host))


async def _execute(
    deps: ContainmentDeps, conn: Conn, row: asyncpg.Record,
    session_ip: str | None,
) -> tuple[dict[str, Any], str | None]:
    """Run the approved action. Returns (execution_result, external_reference_id).

    Raises IsolationRefused/CloudflareError/DockerError/NotificationError/ValueError for failures
    that should be recorded as FAILED, and MissingConfigError for missing credentials (the action
    then stays PENDING_APPROVAL so it can be retried once configured).
    """
    s = deps.settings
    action_type: str = row["action_type"]
    incident_id: uuid.UUID = row["incident_id"]
    params: dict[str, Any] = row["action_parameters"]

    if action_type == "BLOCK_IP_CLOUDFLARE_WAF":
        try:
            block = BlockParams.model_validate(params)
        except ValidationError:
            raise ValueError("stored action parameters are invalid") from None
        why = protected_reason(
            block.ip, session_ips=[session_ip] if session_ip else [],
            extra_protected=parse_ip_list(s.protected_ips))
        if why is not None:
            raise ValueError(f"refused at execution time: {why}")
        if not await _target_belongs_to_incident(conn, incident_id, ip=block.ip):
            raise ValueError("refused at execution time: IP is not part of this incident's telemetry")
        if block.mode not in ALLOWED_MODES:
            raise ValueError("unsupported Cloudflare mode")
        cf = CloudflareClient(deps.http, s)  # MissingConfigError propagates: nothing was attempted
        result = await cf.block_ip(block.ip, mode=block.mode, note=f"ThreatDetekt incident {incident_id}")
        return result, result["rule_id"]

    if action_type == "ISOLATE_DOCKER_CONTAINER":
        try:
            iso = IsolateParams.model_validate(params)
        except ValidationError:
            raise ValueError("stored action parameters are invalid") from None
        if not HOSTNAME_RE.fullmatch(iso.container):
            raise ValueError("refused at execution time: invalid container name")
        if not await _target_belongs_to_incident(conn, incident_id, host=iso.container):
            raise ValueError("refused at execution time: container is not part of this incident")
        isolated = await isolate_container(iso.container, s.docker_isolate_label)
        return isolated, f"docker:{isolated['container_id']}"

    if action_type == "DISPATCH_SOC_ESCALATION":
        incident = await conn.fetchrow(
            "SELECT id, title, severity::text AS severity, status::text AS status, primary_ioc, ioc_type, "
            "target_asset, mitre_techniques, ai_executive_summary FROM incidents WHERE id = $1", incident_id)
        if incident is None:
            raise ValueError("incident no longer exists")
        logs = [dict(r) | {"observed_at": r["observed_at"].isoformat()} for r in await conn.fetch(
            "SELECT observed_at, source_type, host(source_ip) AS source_ip, http_method, request_uri "
            "FROM security_logs WHERE incident_id = $1 ORDER BY observed_at DESC LIMIT 15", incident_id)]
        sent = await send_escalation(deps.http, s, dict(incident), logs, row["rationale"])
        delivered = sent["delivered"]
        ref = (delivered.get("email") or {}).get("id") or f"chat:{(delivered.get('chat') or {}).get('provider')}"
        return sent, str(ref)

    raise ValueError(f"unknown action type {action_type!r}")


async def approve_action(
    deps: ContainmentDeps, action_id: uuid.UUID, user: SocUser, session_ip: str | None
) -> dict[str, Any]:
    async with deps.pool.acquire() as conn, conn.transaction():
        row = await _lock_action(conn, action_id)
        if row["status"] != "PENDING_APPROVAL":
            raise ActionError(409, f"Action is {row['status']}, not PENDING_APPROVAL")
        incident_id: uuid.UUID = row["incident_id"]
        ident: dict[str, Any] = {"actor_user_id": user.user_id, "actor_email": user.email}
        await append_audit(conn, action_id, incident_id, "APPROVED", **ident,
                           detail={"action_type": row["action_type"], "parameters": row["action_parameters"],
                                   "session_ip": session_ip})
        try:
            result, external_ref = await _execute(deps, conn, row, session_ip)
        except MissingConfigError as exc:
            raise ActionError(503, str(exc)) from exc  # tx rolls back: still PENDING_APPROVAL
        except (ValueError, IsolationRefused, CloudflareError, DockerError, NotificationError) as exc:
            reason = str(exc)[:500]
            await conn.execute(
                "UPDATE response_actions SET status = 'FAILED', approved_by = $2, failure_reason = $3 "
                "WHERE id = $1", action_id, user.user_id, reason)
            await append_audit(conn, action_id, incident_id, "EXECUTION_FAILED", **ident, detail={"reason": reason})
            log.warning("action %s failed: %s", action_id, reason)
            return await _fetch(conn, action_id)

        await conn.execute(
            "UPDATE response_actions SET status = 'APPROVED_EXECUTED', approved_by = $2, executed_at = now(), "
            "external_reference_id = $3, execution_result = $4, failure_reason = NULL WHERE id = $1",
            action_id, user.user_id, external_ref, result)
        await append_audit(conn, action_id, incident_id, "EXECUTED", **ident,
                           detail={"external_reference_id": external_ref})
        if row["action_type"] in REVERSIBLE:
            await conn.execute(
                "UPDATE incidents SET status = 'CONTAINED' WHERE id = $1 AND status IN ('OPEN', 'INVESTIGATING')",
                incident_id)
        return await _fetch(conn, action_id)


async def reject_action(
    deps: ContainmentDeps, action_id: uuid.UUID, user: SocUser, reason: str | None
) -> dict[str, Any]:
    async with deps.pool.acquire() as conn, conn.transaction():
        row = await _lock_action(conn, action_id)
        if row["status"] != "PENDING_APPROVAL":
            raise ActionError(409, f"Action is {row['status']}, not PENDING_APPROVAL")
        await conn.execute(
            "UPDATE response_actions SET status = 'REJECTED', rejected_by = $2, rejected_at = now() WHERE id = $1",
            action_id, user.user_id)
        await append_audit(conn, action_id, row["incident_id"], "REJECTED", actor_user_id=user.user_id,
                           actor_email=user.email, detail={"reason": (reason or "")[:500]})
        return await _fetch(conn, action_id)


async def rollback_action(deps: ContainmentDeps, action_id: uuid.UUID, user: SocUser) -> dict[str, Any]:
    failure: str | None = None
    async with deps.pool.acquire() as conn, conn.transaction():
        row = await _lock_action(conn, action_id)
        if row["status"] != "APPROVED_EXECUTED":
            raise ActionError(409, f"Only executed actions can be rolled back (status is {row['status']})")
        if row["action_type"] not in REVERSIBLE:
            raise ActionError(409, "This action type cannot be rolled back")
        incident_id: uuid.UUID = row["incident_id"]
        ident: dict[str, Any] = {"actor_user_id": user.user_id, "actor_email": user.email}
        try:
            note = await _undo(deps, row)
        except MissingConfigError as exc:
            raise ActionError(503, str(exc)) from exc
        except (CloudflareError, DockerError, ValueError) as exc:
            failure = str(exc)[:500]
            # The containment is still in force, so the status stays APPROVED_EXECUTED. The failed
            # attempt is audited and committed; the error is raised only after the transaction ends.
            await append_audit(conn, action_id, incident_id, "ROLLBACK_FAILED", **ident, detail={"reason": failure})
        else:
            await conn.execute(
                "UPDATE response_actions SET status = 'ROLLED_BACK', rolled_back_by = $2, rolled_back_at = now() "
                "WHERE id = $1", action_id, user.user_id)
            await append_audit(conn, action_id, incident_id, "ROLLED_BACK", **ident,
                               detail={"external_reference_id": row["external_reference_id"], **note})
            still_contained = await conn.fetchval(
                "SELECT EXISTS (SELECT 1 FROM response_actions WHERE incident_id = $1 "
                "AND status = 'APPROVED_EXECUTED' AND action_type = ANY($2::text[]))",
                incident_id, sorted(REVERSIBLE))
            if not still_contained:
                await conn.execute(
                    "UPDATE incidents SET status = 'INVESTIGATING' WHERE id = $1 AND status = 'CONTAINED'",
                    incident_id)
            return await _fetch(conn, action_id)
    raise ActionError(502, f"Rollback failed and the action is still in force: {failure}")


async def _undo(deps: ContainmentDeps, row: asyncpg.Record) -> dict[str, Any]:
    ref = row["external_reference_id"]
    if row["action_type"] == "BLOCK_IP_CLOUDFLARE_WAF":
        if not ref:
            raise ValueError("no Cloudflare rule id was recorded for this action")
        cf = CloudflareClient(deps.http, deps.settings)
        try:
            await cf.delete_rule(ref)
        except CloudflareError as exc:
            if not exc.not_found:
                raise
            return {"note": "rule was already absent in Cloudflare"}
        return {}
    result = row["execution_result"]
    if not result:
        raise ValueError("no network snapshot was recorded for this action")
    return await restore_container(result)


async def _fetch(conn: Conn, action_id: uuid.UUID) -> dict[str, Any]:
    row = await conn.fetchrow(
        f"SELECT {_ACTION_COLUMNS} FROM response_actions WHERE id = $1", action_id)  # noqa: S608
    assert row is not None
    return dict(row)


async def delete_incident(deps: ContainmentDeps, incident_id: uuid.UUID, user: SocUser) -> None:
    """Delete an incident. Refused while a containment action is still in force: deleting the row
    would cascade away the Cloudflare rule id / network snapshot needed to undo it."""
    async with deps.pool.acquire() as conn, conn.transaction():
        if await conn.fetchval("SELECT id FROM incidents WHERE id = $1 FOR UPDATE", incident_id) is None:
            raise ActionError(404, "Incident not found")
        active = await conn.fetch(
            "SELECT id, action_type FROM response_actions WHERE incident_id = $1 "
            "AND status = 'APPROVED_EXECUTED' AND action_type = ANY($2::text[])", incident_id, sorted(REVERSIBLE))
        if active:
            raise ActionError(409, f"{len(active)} containment action(s) are still in force; roll them back first")
        for a in await conn.fetch("SELECT id FROM response_actions WHERE incident_id = $1", incident_id):
            await append_audit(conn, a["id"], incident_id, "INCIDENT_DELETED",
                               actor_user_id=user.user_id, actor_email=user.email)
        await conn.execute("DELETE FROM incidents WHERE id = $1", incident_id)
