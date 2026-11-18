"""Live Attack Trigger Bar (PRD 3.5): run real attacks / real feed records through the real pipeline.

Both actions need SOC_ADMIN, are rate-limited per analyst (denial-of-wallet), and
take no free-form input: the honeypot URL comes from configuration, the payloads from a fixed list of
classic SQL-injection probes, and feed records from the database. Nothing here can reach an arbitrary host.
"""

from __future__ import annotations

import asyncio
import secrets
import time
import uuid
from typing import Any

import asyncpg
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict

from app.auth.deps import SocUser, require_soc_role
from app.ingest.feed_incident import FeedChoice, NoFeedRecord, open_incident_from_feed
from app.osint.infra import RedisClient

router = APIRouter(prefix="/api/v1/trigger", tags=["trigger"])
_ADMIN = require_soc_role("SOC_ADMIN")

# Textbook injection strings against a honeypot we own (not credentials or targets).
SQLI_PROBES: tuple[str, ...] = (
    "/products?id=1' OR '1'='1' --",
    "/login?user=admin' OR 1=1--&pass=x",
    "/search?q=1' UNION SELECT username,password FROM users--",
    "/item?id=1; DROP TABLE users--",
)
PROBE_UA = "Mozilla/5.0 (ThreatDetekt live attack trigger)"


class FeedBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: FeedChoice


async def _rate_limit(redis: RedisClient, user: SocUser, limit: int) -> None:
    key = f"trigger:{user.user_id}"
    n = await redis.incr(key)
    if n == 1:
        await redis.expire(key, 3600)
    if n > limit:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Hourly limit reached. Please try again later.")


@router.post("/sqli-probe")
async def sqli_probe(request: Request, user: SocUser = Depends(_ADMIN)) -> dict[str, Any]:  # noqa: B008
    """Send a real SQL-injection request to the honeypot, then wait for the ingestor to bring its log
    line back through the signed pipeline and report what the platform made of it."""
    state = request.app.state
    s = state.settings
    await _rate_limit(state.redis, user, s.trigger_per_hour)
    marker = uuid.uuid4().hex
    path = secrets.choice(SQLI_PROBES)
    url = f"{s.honeypot_url.rstrip('/')}{path}{'&' if '?' in path else '?'}soc_probe={marker}"
    http: httpx.AsyncClient = state.http
    try:
        resp = await http.get(url, headers={"User-Agent": PROBE_UA}, timeout=10, follow_redirects=False)
    except httpx.HTTPError:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY,
                            "The honeypot is unreachable right now. Please try again shortly."
                            ) from None

    pool: asyncpg.Pool[asyncpg.Record] = state.pool
    deadline = time.monotonic() + s.trigger_wait_seconds
    row: asyncpg.Record | None = None
    while time.monotonic() < deadline:
        row = await pool.fetchrow(
            "SELECT l.id, l.incident_id, host(l.source_ip) AS source_ip, l.detection, "
            "i.severity::text AS severity FROM security_logs l LEFT JOIN incidents i ON i.id = l.incident_id "
            "WHERE l.source_type = 'nginx_honeypot' AND position($1 in l.request_uri) > 0 LIMIT 1", marker)
        if row is not None:
            break
        await asyncio.sleep(1.0)
    base = {"marker": marker, "request": path, "honeypot_status": resp.status_code}
    if row is None:
        raise HTTPException(
            status.HTTP_504_GATEWAY_TIMEOUT,
            f"The probe was sent (HTTP {resp.status_code}) but its log entry has not arrived within "
            f"{s.trigger_wait_seconds}s. Telemetry collection may be delayed; check the incident queue shortly. "
            f"Reference: {marker}.")
    rules = (row["detection"] or {}).get("rules", [])
    return {**base, "log_id": str(row["id"]), "source_ip": row["source_ip"], "rules": rules,
            "incident_id": str(row["incident_id"]) if row["incident_id"] else None,
            "severity": row["severity"]}


@router.post("/feed-incident")
async def feed_incident(
    body: FeedBody, request: Request, user: SocUser = Depends(_ADMIN)  # noqa: B008
) -> dict[str, Any]:
    """Promote the next live record of a threat-intel feed to an incident (ThreatFox/URLhaus malware IoC,
    Feodo C2, or the most-reported DShield source)."""
    state = request.app.state
    await _rate_limit(state.redis, user, state.settings.trigger_per_hour)
    try:
        return await open_incident_from_feed(state.pool, body.source)
    except NoFeedRecord as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from None
