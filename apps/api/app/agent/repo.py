"""Database access for investigations. Every statement is parameterized (PRD 5.3)."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

import asyncpg

from app.agent.schemas import InvestigationReport, ProposedAction
from app.containment.audit import append_audit

if TYPE_CHECKING:
    Pool = asyncpg.Pool[asyncpg.Record]  # generic only in the stubs, not at runtime


async def load_incident(pool: Pool, incident_id: uuid.UUID) -> dict[str, Any] | None:
    row = await pool.fetchrow(
        "SELECT id, title, severity::text AS severity, status::text AS status, primary_ioc, "
        "ioc_type, target_asset, created_at FROM incidents WHERE id = $1",
        incident_id,
    )
    return dict(row) if row else None


async def load_logs(pool: Pool, incident_id: uuid.UUID, limit: int = 20) -> list[dict[str, Any]]:
    rows = await pool.fetch(
        "SELECT source_type, host(source_ip) AS source_ip, target_host, http_method, request_uri, "
        "file_hash_sha256, cve_id, raw_payload, observed_at FROM security_logs "
        "WHERE incident_id = $1 ORDER BY observed_at DESC LIMIT $2",
        incident_id, limit,
    )
    return [{**dict(r), "observed_at": r["observed_at"].isoformat()} for r in rows]


async def set_status(pool: Pool, incident_id: uuid.UUID, status: str) -> None:
    await pool.execute(
        "UPDATE incidents SET status = $2::incident_status WHERE id = $1", incident_id, status
    )


async def insert_trace(
    pool: Pool,
    incident_id: uuid.UUID,
    tool_name: str,
    tool_input: dict[str, Any],
    tool_output: dict[str, Any],
    latency_ms: int,
    cached: bool,
) -> uuid.UUID:
    trace_id: uuid.UUID = await pool.fetchval(
        "INSERT INTO incident_tool_traces "
        "(incident_id, tool_name, tool_input, tool_output, latency_ms, cached) "
        "VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
        incident_id, tool_name, tool_input, tool_output, latency_ms, cached,
    )
    return trace_id


async def validate_techniques(pool: Pool, ids: list[str]) -> list[dict[str, str]]:
    """Keep only technique IDs that exist in the real ATT&CK knowledge base (drops hallucinations)."""
    rows = await pool.fetch(
        "SELECT id, name, tactic FROM mitre_knowledge_base "
        "WHERE category = 'MITRE_TECHNIQUE' AND id = ANY($1::text[]) ORDER BY id",
        ids,
    )
    return [{"id": r["id"], "name": r["name"], "tactic": r["tactic"] or ""} for r in rows]


async def apply_report(
    pool: Pool,
    incident_id: uuid.UUID,
    report: InvestigationReport,
    *,
    severity: str,
    status: str,
    is_false_positive: bool,
    techniques: list[dict[str, str]],
) -> None:
    tactics = sorted({t.strip() for tech in techniques for t in tech["tactic"].split(",") if t.strip()})
    await pool.execute(
        "UPDATE incidents SET severity = $2::incident_severity, status = $3::incident_status, "
        "ai_executive_summary = $4, ai_root_cause_analysis = $5, confidence_score = $6, "
        "is_false_positive = $7, mitre_tactics = $8, mitre_techniques = $9 WHERE id = $1",
        incident_id, severity, status, report.executive_summary, report.root_cause_analysis,
        report.confidence_score, is_false_positive, tactics, techniques,
    )


async def insert_pending_actions(
    pool: Pool, incident_id: uuid.UUID, actions: list[ProposedAction]
) -> list[dict[str, Any]]:
    """Create PENDING_APPROVAL rows (never executed here). Skips duplicates of open proposals."""
    created: list[dict[str, Any]] = []
    for a in actions:
        params: dict[str, Any] = {"risk_level": a.risk_level}
        if a.action_type == "BLOCK_IP_CLOUDFLARE_WAF":
            params.update(ip=a.target, mode="block")
        elif a.action_type == "ISOLATE_DOCKER_CONTAINER":
            params.update(container=a.target)
        else:
            params.update(channel="soc")
        exists = await pool.fetchval(
            "SELECT 1 FROM response_actions WHERE incident_id = $1 AND action_type = $2 "
            "AND action_parameters @> $3::jsonb AND status IN ('PENDING_APPROVAL','APPROVED_EXECUTED')",
            incident_id, a.action_type, {k: v for k, v in params.items() if k != "risk_level"},
        )
        if exists:
            continue
        row = await pool.fetchrow(
            "INSERT INTO response_actions (incident_id, action_type, action_parameters, rationale, status) "
            "VALUES ($1, $2, $3, $4, 'PENDING_APPROVAL') RETURNING id",
            incident_id, a.action_type, params, a.rationale,
        )
        assert row is not None
        await append_audit(pool, row["id"], incident_id, "PROPOSED",
                           detail={"action_type": a.action_type, "parameters": params, "proposed_by": "ai_agent"})
        created.append({"id": str(row["id"]), "action_type": a.action_type, **params})
    return created
