"""Verify the seeded Supabase pgvector knowledge base with a REAL embedding query.

Skipped (with a reason) unless DATABASE_URL and OPENAI_API_KEY are configured.
"""

from __future__ import annotations

import httpx
import pytest

from app.config import Settings
from app.db import create_pool
from app.knowledge.embeddings import embed_texts
from app.knowledge.seeder import vector_literal

pytestmark = pytest.mark.live


@pytest.fixture
def settings() -> Settings:
    try:
        s = Settings()
        s.require("database_url")
        s.require("openai_api_key")
    except Exception as exc:  # noqa: BLE001 - any config failure means "not configured"
        pytest.skip(f"DATABASE_URL / OPENAI_API_KEY not configured: {exc.__class__.__name__}")
    return s


async def test_kb_rows_present_and_dimension(settings: Settings) -> None:
    pool = await create_pool(settings.database_url.get_secret_value(), max_size=1)
    try:
        techniques = await pool.fetchval(
            "SELECT count(*) FROM mitre_knowledge_base WHERE category = $1", "MITRE_TECHNIQUE"
        )
        kev = await pool.fetchval(
            "SELECT count(*) FROM mitre_knowledge_base WHERE category = $1", "CISA_KEV"
        )
        dims = await pool.fetchval(
            "SELECT vector_dims(embedding) FROM mitre_knowledge_base WHERE id = $1", "T1190"
        )
        log4shell = await pool.fetchval(
            "SELECT count(*) FROM mitre_knowledge_base WHERE id = $1", "CVE-2021-44228"
        )
    finally:
        await pool.close()

    assert techniques > 500
    assert kev > 1000
    assert dims == 1536
    assert log4shell == 1


async def test_semantic_search_maps_sqli_to_exploit_public_facing_app(settings: Settings) -> None:
    query = "SQL injection attack against a public-facing web application login form"
    async with httpx.AsyncClient(timeout=60.0) as client:
        [vec] = await embed_texts(
            client,
            settings.openai_api_key.get_secret_value(),
            [query],
            model=settings.embedding_model,
        )

    pool = await create_pool(settings.database_url.get_secret_value(), max_size=1)
    try:
        rows = await pool.fetch(
            "SELECT id, similarity FROM match_knowledge($1::vector, 5, $2)",
            vector_literal(vec),
            "MITRE_TECHNIQUE",
        )
    finally:
        await pool.close()

    ids = [r["id"] for r in rows]
    assert "T1190" in ids, f"expected T1190 in top 5, got {ids}"
    assert all(0.0 < r["similarity"] <= 1.0 for r in rows)


def test_missing_required_config_fails_loudly(monkeypatch: pytest.MonkeyPatch) -> None:
    from pydantic import ValidationError

    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
