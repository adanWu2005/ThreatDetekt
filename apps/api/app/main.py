from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import anthropic
import asyncpg
import redis.asyncio as aioredis
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.actions import router as actions_router
from app.api.dashboard import router as dashboard_router
from app.api.demo import router as demo_router
from app.api.incidents import router as incidents_router
from app.api.ingest import router as ingest_router
from app.api.trigger import router as trigger_router
from app.config import get_settings
from app.db import create_pool
from app.demo.service import janitor as demo_janitor
from app.osint.clients import OsintClients, make_http_client
from app.osint.infra import DailyQuota, OsintCache, RateLimiter
from app.osint.tools import ToolContext


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()  # fails fast if required config is missing
    pool = await create_pool(settings.database_url.get_secret_value())
    redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)
    http = make_http_client()
    clients = OsintClients(
        http, settings, redis_client,
        OsintCache(redis_client, settings.osint_cache_ttl_seconds),
        RateLimiter(redis_client), DailyQuota(redis_client),
    )
    app.state.settings = settings
    app.state.pool = pool
    app.state.redis = redis_client
    app.state.http = http
    app.state.tool_context = ToolContext(settings=settings, pool=pool, http=http, clients=clients)
    # Shared LLM client for triage + auto-investigation; None (and reported, never faked) without a key.
    llm = anthropic.AsyncAnthropic(api_key=settings.require("anthropic_api_key")) if settings.has(
        "anthropic_api_key") else None
    app.state.llm = llm
    app.state.background_tasks = set()
    if settings.demo_signup_enabled:
        # Fail fast if demo accounts cannot work, instead of when the first visitor clicks the button.
        settings.require("supabase_url")
        settings.require("supabase_service_role_key")
        janitor_task = asyncio.create_task(demo_janitor(settings, pool, http), name="demo-janitor")
        app.state.background_tasks.add(janitor_task)
        janitor_task.add_done_callback(app.state.background_tasks.discard)
    try:
        yield
    finally:
        for task in list(app.state.background_tasks):
            task.cancel()
        if llm is not None:
            await llm.close()
        await http.aclose()
        await redis_client.aclose()
        await pool.close()


app = FastAPI(title="ThreatDetekt", version="0.4.0", lifespan=lifespan)
# Browser origins come from configuration; the API authenticates with bearer tokens (no cookies),
# so credentials are not allowed cross-origin.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in get_settings().cors_origins.split(",") if o.strip()],
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    allow_credentials=False,
)
app.include_router(incidents_router)
app.include_router(actions_router)
app.include_router(ingest_router)
app.include_router(dashboard_router)
app.include_router(trigger_router)
app.include_router(demo_router)


@app.get("/healthz")
async def healthz() -> dict[str, object]:
    pool: asyncpg.Pool[asyncpg.Record] = app.state.pool
    redis_client: aioredis.Redis = app.state.redis
    db_ok = await pool.fetchval("SELECT 1") == 1
    redis_ok = bool(await redis_client.ping())
    kb_rows = await pool.fetchval("SELECT count(*) FROM mitre_knowledge_base")
    return {"status": "ok", "database": db_ok, "redis": redis_ok, "knowledge_base_rows": kb_rows}
