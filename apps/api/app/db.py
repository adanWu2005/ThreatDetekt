"""asyncpg pool. All queries elsewhere must be parameterized (PRD 5.3)."""

from __future__ import annotations

import json

import asyncpg


async def _init_connection(conn: asyncpg.Connection[asyncpg.Record]) -> None:
    # json/jsonb <-> Python objects, so callers pass dicts/lists and never build JSON by hand.
    for typename in ("json", "jsonb"):
        await conn.set_type_codec(
            typename, encoder=json.dumps, decoder=json.loads, schema="pg_catalog"
        )


async def create_pool(dsn: str, *, max_size: int = 5) -> asyncpg.Pool[asyncpg.Record]:
    # statement_cache_size=0: required for Supabase's pgbouncer (transaction-mode) poolers.
    pool = await asyncpg.create_pool(
        dsn, min_size=1, max_size=max_size, statement_cache_size=0, init=_init_connection
    )
    if pool is None:  # pragma: no cover - asyncpg only returns None when awaited oddly
        raise RuntimeError("Failed to create database pool")
    return pool
