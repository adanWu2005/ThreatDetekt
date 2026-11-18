"""Real Supabase Auth users for RBAC tests (PRD section 6, test 4).

Users are created through the Auth admin API with the service-role key, signed in with the
password grant to obtain genuine JWTs, and deleted afterwards. Nothing is faked: the API under
test verifies these tokens against the project's real signing keys.
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

import asyncpg
import httpx
import pytest

from app.auth.deps import SocRole, SocUser
from app.config import Settings


@dataclass
class TestUser:
    __test__ = False  # not a pytest class

    soc: SocUser
    token: str

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}


@asynccontextmanager
async def real_user(
    settings: Settings, pool: asyncpg.Pool[asyncpg.Record], role: SocRole
) -> AsyncIterator[TestUser]:
    if not settings.has("supabase_url") or not settings.has("supabase_service_role_key"):
        pytest.skip("SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY not set")
    base = settings.require("supabase_url").rstrip("/")
    service_key = settings.require("supabase_service_role_key")
    admin = {"apikey": service_key, "Authorization": f"Bearer {service_key}"}
    email = f"soc-test-{role.lower()}-{uuid.uuid4().hex[:10]}@example.com"
    password = secrets.token_urlsafe(24)

    async with httpx.AsyncClient(timeout=30) as http:
        created = await http.post(f"{base}/auth/v1/admin/users", headers=admin, json={
            "email": email, "password": password, "email_confirm": True})
        assert created.status_code in (200, 201), f"cannot create Supabase test user: {created.text[:200]}"
        user_id = uuid.UUID(created.json()["id"])
        try:
            await pool.execute(
                "INSERT INTO soc_members (user_id, email, role) VALUES ($1, $2, $3::soc_role)",
                user_id, email, role)
            token_resp = await http.post(
                f"{base}/auth/v1/token?grant_type=password", headers={"apikey": service_key},
                json={"email": email, "password": password})
            assert token_resp.status_code == 200, f"cannot sign in test user: {token_resp.text[:200]}"
            yield TestUser(SocUser(user_id=user_id, email=email, role=role), token_resp.json()["access_token"])
        finally:
            await pool.execute("DELETE FROM soc_members WHERE user_id = $1", user_id)
            await http.delete(f"{base}/auth/v1/admin/users/{user_id}", headers=admin)
