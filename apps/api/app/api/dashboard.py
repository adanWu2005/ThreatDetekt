"""Read-only endpoints behind the War Room dashboard (PRD 3.5). Any authenticated SOC member may read."""

from __future__ import annotations

from typing import Any

import asyncpg
from fastapi import APIRouter, Depends, Request

from app.auth.deps import SocUser, get_current_user
from app.ingest.models import LOCAL_SOURCES

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/me")
async def me(user: SocUser = Depends(get_current_user)) -> dict[str, str]:  # noqa: B008
    """Who the API believes the caller is. The UI uses the role to hide controls; the API enforces it."""
    return {"user_id": str(user.user_id), "email": user.email, "role": user.role}


@router.get("/dashboard/stats")
async def stats(request: Request, _: SocUser = Depends(get_current_user)) -> dict[str, Any]:  # noqa: B008
    pool: asyncpg.Pool[asyncpg.Record] = request.app.state.pool
    local = sorted(LOCAL_SOURCES)

    by_severity = {r["severity"]: r["n"] for r in await pool.fetch(
        "SELECT severity::text AS severity, count(*) AS n FROM incidents "
        "WHERE status NOT IN ('CLOSED', 'FALSE_POSITIVE') GROUP BY 1")}
    by_status = {r["status"]: r["n"] for r in await pool.fetch(
        "SELECT status::text AS status, count(*) AS n FROM incidents GROUP BY 1")}

    # Mean time to detect: first real local event of the incident -> the moment the incident was opened.
    mttd = await pool.fetchrow(
        "SELECT count(*) AS n, avg(d) AS mean_s, percentile_cont(0.5) WITHIN GROUP (ORDER BY d) AS median_s FROM ("
        "  SELECT greatest(extract(epoch FROM (i.created_at - f.first_seen)), 0) AS d FROM incidents i "
        "  JOIN LATERAL (SELECT min(observed_at) AS first_seen FROM security_logs "
        "                WHERE incident_id = i.id AND source_type = ANY($1::text[])) f ON f.first_seen IS NOT NULL"
        ") t", local)

    # False-positive auto-closure: of the incidents the AI has assessed, how many were closed as benign
    # (the agent only honours a false-positive verdict with GreyNoise benign/RIOT evidence).
    fp = await pool.fetchrow(
        "SELECT count(*) FILTER (WHERE ai_executive_summary IS NOT NULL) AS assessed, "
        "count(*) FILTER (WHERE is_false_positive) AS auto_closed FROM incidents")

    # Attacker origins: addresses behind incidents, with the country an intelligence source reported
    # (AbuseIPDB via the agent's own traces, or the Feodo record). NULL when no source said.
    origins = await pool.fetch(
        "SELECT host(l.source_ip) AS ip, count(*) AS events, count(DISTINCT l.incident_id) AS incidents, "
        "max(l.observed_at) AS last_seen, COALESCE("
        "  (SELECT t.tool_output->'sources'->'abuseipdb'->>'countryCode' FROM incident_tool_traces t "
        "   WHERE t.tool_name = 'enrich_ip_intelligence' AND t.tool_input->>'ip' = host(l.source_ip) "
        "   ORDER BY t.created_at DESC LIMIT 1),"
        "  (SELECT f.raw_payload->>'country' FROM security_logs f "
        "   WHERE f.source_type = 'feodo_live' AND f.source_ip = l.source_ip LIMIT 1)) AS country "
        "FROM security_logs l WHERE l.incident_id IS NOT NULL AND l.source_ip IS NOT NULL "
        "AND l.source_type <> 'cisa_kev_live' GROUP BY l.source_ip ORDER BY events DESC, last_seen DESC LIMIT 10")

    feeds = {r["source_type"]: r["n"] for r in await pool.fetch(
        "SELECT source_type, count(*) AS n FROM security_logs WHERE observed_at >= now() - interval '24 hours' "
        "GROUP BY 1")}

    return {
        "open_by_severity": {s: by_severity.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
        "by_status": by_status,
        "total_incidents": sum(by_status.values()),
        "mttd": {"incidents": mttd["n"] if mttd else 0,
                 "mean_seconds": float(mttd["mean_s"]) if mttd and mttd["mean_s"] is not None else None,
                 "median_seconds": float(mttd["median_s"]) if mttd and mttd["median_s"] is not None else None},
        "false_positive": {"assessed": fp["assessed"] if fp else 0, "auto_closed": fp["auto_closed"] if fp else 0,
                           "rate": (fp["auto_closed"] / fp["assessed"]) if fp and fp["assessed"] else None},
        "attacker_origins": [dict(r) for r in origins],
        "events_last_24h": feeds,
    }
