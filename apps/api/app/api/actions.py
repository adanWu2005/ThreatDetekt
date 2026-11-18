"""Containment endpoints. Approve / reject / rollback require SOC_ADMIN or INCIDENT_RESPONDER;
SECURITY_AUDITOR is read-only and receives 403 (PRD 5.4)."""

from __future__ import annotations

import uuid
from typing import Any, Literal

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from app.auth.deps import SocUser, get_current_user, require_soc_role
from app.containment.audit import verify_chain
from app.containment.service import (
    ActionError,
    ContainmentDeps,
    approve_action,
    reject_action,
    rollback_action,
)

router = APIRouter(prefix="/api/v1/actions", tags=["containment"])
_RESPONDER = require_soc_role("SOC_ADMIN", "INCIDENT_RESPONDER")
ActionStatus = Literal["PENDING_APPROVAL", "APPROVED_EXECUTED", "FAILED", "REJECTED", "ROLLED_BACK"]


class RejectBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(default=None, max_length=500)


def _deps(request: Request) -> ContainmentDeps:
    s = request.app.state
    return ContainmentDeps(settings=s.settings, pool=s.pool, http=s.http)


def _session_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("")
async def list_actions(
    request: Request,
    incident_id: uuid.UUID | None = None,
    status: ActionStatus | None = None,
    limit: int = 100,
    _: SocUser = Depends(get_current_user),  # noqa: B008
) -> list[dict[str, Any]]:
    pool: asyncpg.Pool[asyncpg.Record] = request.app.state.pool
    rows = await pool.fetch(
        "SELECT id, incident_id, action_type, action_parameters, rationale, status::text AS status, "
        "external_reference_id, failure_reason, approved_by, executed_at, created_at, rolled_back_at "
        "FROM response_actions WHERE ($1::uuid IS NULL OR incident_id = $1) "
        "AND ($2::text IS NULL OR status::text = $2) ORDER BY created_at DESC LIMIT $3",
        incident_id, status, min(max(limit, 1), 500),
    )
    return [dict(r) for r in rows]


@router.get("/{action_id}/audit")
async def action_audit(
    action_id: uuid.UUID, request: Request, _: SocUser = Depends(get_current_user)  # noqa: B008
) -> dict[str, Any]:
    pool: asyncpg.Pool[asyncpg.Record] = request.app.state.pool
    rows = [dict(r) for r in await pool.fetch(
        "SELECT id, action_id, incident_id, actor_user_id, actor_email, event, detail, prev_hash, row_hash, "
        "created_at FROM response_action_audit WHERE action_id = $1 ORDER BY created_at, id", action_id)]
    return {"action_id": action_id, "chain_valid": verify_chain(rows), "entries": rows}


@router.post("/{action_id}/approve")
async def approve(
    action_id: uuid.UUID, request: Request, user: SocUser = Depends(_RESPONDER)  # noqa: B008
) -> dict[str, Any]:
    try:
        return await approve_action(_deps(request), action_id, user, _session_ip(request))
    except ActionError as exc:
        raise HTTPException(exc.status_code, exc.message) from None


@router.post("/{action_id}/reject")
async def reject(
    action_id: uuid.UUID, request: Request, body: RejectBody | None = None,
    user: SocUser = Depends(_RESPONDER),  # noqa: B008
) -> dict[str, Any]:
    try:
        return await reject_action(_deps(request), action_id, user, body.reason if body else None)
    except ActionError as exc:
        raise HTTPException(exc.status_code, exc.message) from None


@router.post("/{action_id}/rollback")
async def rollback(
    action_id: uuid.UUID, request: Request, user: SocUser = Depends(_RESPONDER)  # noqa: B008
) -> dict[str, Any]:
    try:
        return await rollback_action(_deps(request), action_id, user)
    except ActionError as exc:
        raise HTTPException(exc.status_code, exc.message) from None
