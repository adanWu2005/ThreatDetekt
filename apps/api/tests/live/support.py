"""Shared helpers for live tests: real indicators from real public feeds, real service wiring."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import asyncpg
import httpx
import pytest
import redis.asyncio as aioredis

from app.config import Settings
from app.db import create_pool
from app.osint.clients import OsintClients, make_http_client
from app.osint.infra import DailyQuota, OsintCache, RateLimiter
from app.osint.tools import ToolContext

TOR_EXIT_LIST = "https://check.torproject.org/torbulkexitlist"
FEODO_BLOCKLIST = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"


def load_settings_or_skip() -> Settings:
    try:
        s = Settings()
        s.require("database_url")
        s.require("openai_api_key")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"base configuration missing: {type(exc).__name__}")
    return s


async def tor_exit_nodes(limit: int = 25) -> list[str]:
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as c:
        resp = await c.get(TOR_EXIT_LIST)
        resp.raise_for_status()
    ips = [line.strip() for line in resp.text.splitlines() if line.strip() and ":" not in line]
    return ips[:limit]


async def feodo_c2_records(limit: int = 10) -> list[dict[str, Any]]:
    """Real, currently listed botnet C2 servers from abuse.ch Feodo Tracker."""
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as c:
        resp = await c.get(FEODO_BLOCKLIST)
        resp.raise_for_status()
    records: list[dict[str, Any]] = resp.json()
    if not records:
        pytest.skip("Feodo Tracker currently lists no C2 servers")
    return records[:limit]


@dataclass
class LiveEnv:
    settings: Settings
    pool: asyncpg.Pool[asyncpg.Record]
    redis: aioredis.Redis
    http: httpx.AsyncClient
    clients: OsintClients
    ctx: ToolContext


async def build_env() -> AsyncIterator[LiveEnv]:
    settings = load_settings_or_skip()
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    try:
        await redis_client.ping()
    except Exception:  # noqa: BLE001
        await redis_client.aclose()
        pytest.skip(f"Redis not reachable at {settings.redis_url} (docker compose up -d redis)")
    pool = await create_pool(settings.database_url.get_secret_value(), max_size=2)
    http = make_http_client()
    clients = OsintClients(http, settings, redis_client,
                           OsintCache(redis_client, settings.osint_cache_ttl_seconds),
                           RateLimiter(redis_client), DailyQuota(redis_client))
    try:
        yield LiveEnv(settings, pool, redis_client, http, clients,
                      ToolContext(settings=settings, pool=pool, http=http, clients=clients))
    finally:
        await http.aclose()
        await redis_client.aclose()
        await pool.close()


async def insert_incident_with_log(
    pool: asyncpg.Pool[asyncpg.Record],
    *,
    ip: str,
    target_host: str,
    source_type: str,
    raw_payload: dict[str, Any],
    method: str | None = None,
    uri: str | None = None,
    title: str,
) -> uuid.UUID:
    incident_id: uuid.UUID = await pool.fetchval(
        "INSERT INTO incidents (title, severity, primary_ioc, ioc_type, target_asset) "
        "VALUES ($1, 'MEDIUM', $2, 'ip', $3) RETURNING id",
        title, ip, target_host,
    )
    await pool.execute(
        "INSERT INTO security_logs (incident_id, source_type, source_ip, target_host, http_method, "
        "request_uri, raw_payload) VALUES ($1, $2, $3::inet, $4, $5, $6, $7)",
        incident_id, source_type, ip, target_host, method, uri, raw_payload,
    )
    return incident_id


async def delete_incident(pool: asyncpg.Pool[asyncpg.Record], incident_id: uuid.UUID) -> None:
    await pool.execute("DELETE FROM security_logs WHERE incident_id = $1", incident_id)
    await pool.execute("DELETE FROM incidents WHERE id = $1", incident_id)  # cascades traces/actions
