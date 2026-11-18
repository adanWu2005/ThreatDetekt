"""Apply supabase/migrations/*.sql in order, recording each in public.schema_migrations.

Usage (from apps/api):  python scripts/apply_migrations.py
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from app.config import get_settings
from app.db import create_pool

MIGRATIONS_DIR = Path(__file__).resolve().parents[3] / "supabase" / "migrations"


async def run() -> None:
    pool = await create_pool(get_settings().database_url.get_secret_value(), max_size=1)
    try:
        async with pool.acquire() as conn:
            await conn.execute(
                "CREATE TABLE IF NOT EXISTS public.schema_migrations ("
                "filename TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
            )
            rows = await conn.fetch("SELECT filename FROM schema_migrations")
            applied = {r["filename"] for r in rows}
            files = sorted(MIGRATIONS_DIR.glob("*.sql"))
            if not files:
                raise SystemExit(f"No migrations found in {MIGRATIONS_DIR}")
            for path in files:
                if path.name in applied:
                    print(f"skip   {path.name} (already applied)")
                    continue
                async with conn.transaction():
                    await conn.execute(path.read_text(encoding="utf-8"))
                    await conn.execute(
                        "INSERT INTO schema_migrations (filename) VALUES ($1)", path.name
                    )
                print(f"applied {path.name}")
    finally:
        await pool.close()


if __name__ == "__main__":
    asyncio.run(run())
