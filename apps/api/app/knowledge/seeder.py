"""Download real MITRE ATT&CK + CISA KEV data, embed it, and upsert into pgvector."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import asyncpg
import httpx

from app.config import Settings
from app.db import create_pool
from app.knowledge.embeddings import embed_batches
from app.knowledge.kev import CISA_KEV_URL, parse_kev_catalog
from app.knowledge.mitre import MITRE_ENTERPRISE_URL, parse_mitre_bundle
from app.knowledge.models import KnowledgeEntry

UPSERT_SQL = """
INSERT INTO mitre_knowledge_base
  (id, category, name, tactic, description, mitigation, detection, url, embedding, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::vector, now())
ON CONFLICT (id) DO UPDATE SET
  category = EXCLUDED.category,
  name = EXCLUDED.name,
  tactic = EXCLUDED.tactic,
  description = EXCLUDED.description,
  mitigation = EXCLUDED.mitigation,
  detection = EXCLUDED.detection,
  url = EXCLUDED.url,
  embedding = EXCLUDED.embedding,
  updated_at = now()
"""

HTTP_TIMEOUT = httpx.Timeout(300.0, connect=20.0)


@dataclass(frozen=True)
class SeedReport:
    mitre_techniques: int
    cisa_kev: int
    embedded: int
    upserted: int


def vector_literal(vec: list[float]) -> str:
    return "[" + ",".join(repr(x) for x in vec) + "]"


async def fetch_json(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    resp = await client.get(url, follow_redirects=True)
    resp.raise_for_status()
    data: dict[str, Any] = resp.json()
    return data


async def load_entries(
    client: httpx.AsyncClient,
) -> tuple[list[KnowledgeEntry], list[KnowledgeEntry]]:
    bundle = await fetch_json(client, MITRE_ENTERPRISE_URL)
    catalog = await fetch_json(client, CISA_KEV_URL)
    return parse_mitre_bundle(bundle), parse_kev_catalog(catalog)


async def upsert_entries(
    pool: asyncpg.Pool[asyncpg.Record],
    entries: list[KnowledgeEntry],
    vectors: list[list[float]],
    *,
    chunk: int = 200,
) -> int:
    rows = [
        (e.id, e.category, e.name, e.tactic, e.description, e.mitigation, e.detection, e.url,
         vector_literal(v))
        for e, v in zip(entries, vectors, strict=True)
    ]
    async with pool.acquire() as conn:
        for start in range(0, len(rows), chunk):
            await conn.executemany(UPSERT_SQL, rows[start : start + chunk])
    return len(rows)


async def seed(
    settings: Settings, *, dry_run: bool = False, refresh: bool = False
) -> SeedReport:
    """Embed and upsert batch by batch. Already-stored ids are skipped unless refresh=True,
    so an interrupted run resumes where it stopped."""
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        techniques, kev = await load_entries(client)
        if dry_run:
            return SeedReport(len(techniques), len(kev), 0, 0)

        entries = techniques + kev
        pool = await create_pool(settings.database_url.get_secret_value())
        embedded = upserted = 0
        try:
            if not refresh:
                rows = await pool.fetch("SELECT id FROM mitre_knowledge_base")
                have = {r["id"] for r in rows}
                entries = [e for e in entries if e.id not in have]
                print(f"{len(have)} rows already stored; {len(entries)} to embed", flush=True)
            async for start, vectors in embed_batches(
                client,
                settings.openai_api_key.get_secret_value(),
                [e.embedding_text() for e in entries],
                model=settings.embedding_model,
                dimensions=settings.embedding_dimensions,
                tokens_per_minute=settings.embedding_tokens_per_minute,
            ):
                chunk = entries[start : start + len(vectors)]
                upserted += await upsert_entries(pool, chunk, vectors)
                embedded += len(vectors)
                print(f"  stored {embedded}/{len(entries)}", flush=True)
        finally:
            await pool.close()
    return SeedReport(len(techniques), len(kev), embedded, upserted)
