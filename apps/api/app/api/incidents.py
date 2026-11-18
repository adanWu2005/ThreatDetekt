from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

import anthropic
import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import StreamingResponse

from app.agent.loop import AgentDeps, investigate, sse_format
from app.auth.deps import SocUser, get_current_user, require_soc_role
from app.config import MissingConfigError
from app.containment.service import ActionError, ContainmentDeps, delete_incident

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

_SEVERITY_ORDER = (
    "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END"
)


def _pool(request: Request) -> asyncpg.Pool[asyncpg.Record]:
    pool: asyncpg.Pool[asyncpg.Record] = request.app.state.pool
    return pool


@router.get("")
async def list_incidents(
    request: Request, limit: int = 50, _: SocUser = Depends(get_current_user)  # noqa: B008
) -> list[dict[str, Any]]:
    limit = min(max(limit, 1), 200)
    rows = await _pool(request).fetch(
        "SELECT id, title, severity::text AS severity, status::text AS status, primary_ioc, "  # noqa: S608
        "ioc_type, target_asset, confidence_score, is_false_positive, created_at, updated_at "
        f"FROM incidents ORDER BY {_SEVERITY_ORDER}, created_at DESC LIMIT $1",  # fixed constant
        limit,
    )
    return [dict(r) for r in rows]


@router.get("/{incident_id}")
async def get_incident(
    incident_id: uuid.UUID, request: Request, _: SocUser = Depends(get_current_user)  # noqa: B008
) -> dict[str, Any]:
    row = await _pool(request).fetchrow(
        "SELECT id, title, severity::text AS severity, status::text AS status, primary_ioc, "
        "ioc_type, target_asset, mitre_tactics, mitre_techniques, ai_executive_summary, "
        "ai_root_cause_analysis, confidence_score, is_false_positive, created_at, updated_at "
        "FROM incidents WHERE id = $1",
        incident_id,
    )
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found")
    return dict(row)


@router.get("/{incident_id}/logs")
async def get_logs(
    incident_id: uuid.UUID, request: Request, _: SocUser = Depends(get_current_user)  # noqa: B008
) -> list[dict[str, Any]]:
    """The real telemetry rows behind an incident. Fields are attacker-controlled: clients must escape."""
    rows = await _pool(request).fetch(
        "SELECT id, source_type, host(source_ip) AS source_ip, target_host, http_method, request_uri, "
        "file_hash_sha256, cve_id, actor_user, raw_payload, detection, observed_at "
        "FROM security_logs WHERE incident_id = $1 ORDER BY observed_at DESC LIMIT 100",
        incident_id,
    )
    return [dict(r) for r in rows]


@router.get("/{incident_id}/traces")
async def get_traces(
    incident_id: uuid.UUID, request: Request, _: SocUser = Depends(get_current_user)  # noqa: B008
) -> list[dict[str, Any]]:
    rows = await _pool(request).fetch(
        "SELECT id, tool_name, tool_input, tool_output, latency_ms, cached, created_at "
        "FROM incident_tool_traces WHERE incident_id = $1 ORDER BY created_at",
        incident_id,
    )
    return [dict(r) for r in rows]


@router.post("/{incident_id}/investigate")
async def run_investigation(
    incident_id: uuid.UUID,
    request: Request,
    user: SocUser = Depends(require_soc_role("SOC_ADMIN", "INCIDENT_RESPONDER")),  # noqa: B008
) -> StreamingResponse:
    """Run the AI agent and stream every step as Server-Sent Events."""
    state = request.app.state
    try:
        llm = anthropic.AsyncAnthropic(api_key=state.settings.require("anthropic_api_key"))
    except MissingConfigError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    deps = AgentDeps(settings=state.settings, pool=state.pool, redis=state.redis,
                     tools=state.tool_context, llm=llm)
    session_ips = [request.client.host] if request.client else []

    async def stream() -> AsyncIterator[str]:
        try:
            async for ev in investigate(deps, incident_id, session_ips=session_ips):
                yield sse_format(ev)
        finally:
            await llm.close()

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.delete("/{incident_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_incident(
    incident_id: uuid.UUID,
    request: Request,
    user: SocUser = Depends(require_soc_role("SOC_ADMIN", "INCIDENT_RESPONDER")),  # noqa: B008
) -> Response:
    state = request.app.state
    try:
        await delete_incident(ContainmentDeps(settings=state.settings, pool=state.pool, http=state.http),
                              incident_id, user)
    except ActionError as exc:
        raise HTTPException(exc.status_code, exc.message) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)
