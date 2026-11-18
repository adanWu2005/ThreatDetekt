"""Self-service demo accounts, end to end against real Supabase Auth: create, sign in, prove view-only,
rate limit, expiry. Every account created here is deleted again (and so is the Redis counter)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator

import httpx
import pytest
import pytest_asyncio

from app.demo.service import purge_expired
from tests.live.server import running_api
from tests.live.support import LiveEnv

pytestmark = pytest.mark.live

LOCAL_KEY = "demo:ip:127.0.0.1"  # the test client connects from loopback


@pytest.fixture(scope="module")
def api_off() -> Iterator[str]:
    with running_api(auto_investigate=False) as url:  # DEMO_SIGNUP_ENABLED unset: feature is off
        yield url


@pytest.fixture(scope="module")
def api_on() -> Iterator[str]:
    with running_api(auto_investigate=False, extra_env={
        "DEMO_SIGNUP_ENABLED": "true", "DEMO_PER_IP_PER_HOUR": "2", "TURNSTILE_SECRET_KEY": ""}) as url:
        yield url


@pytest.fixture(scope="module")
def api_full() -> Iterator[str]:
    with running_api(auto_investigate=False, extra_env={
        "DEMO_SIGNUP_ENABLED": "true", "DEMO_MAX_ACTIVE": "0", "TURNSTILE_SECRET_KEY": ""}) as url:
        yield url


@pytest.fixture(scope="module")
def api_captcha() -> Iterator[str]:
    # Validation only: with a Turnstile secret configured, a request with no token is refused before
    # any network call, so the secret's value is irrelevant here.
    with running_api(auto_investigate=False, extra_env={
        "DEMO_SIGNUP_ENABLED": "true", "TURNSTILE_SECRET_KEY": "validation-only"}) as url:
        yield url


@pytest_asyncio.fixture
async def cleanup(env: LiveEnv) -> AsyncIterator[list[uuid.UUID]]:
    """Collect user ids to delete (Supabase user, which cascades soc_members) and reset the IP counter."""
    created: list[uuid.UUID] = []
    await env.redis.delete(LOCAL_KEY)
    yield created
    await env.redis.delete(LOCAL_KEY)
    service_key = env.settings.require("supabase_service_role_key")
    base = env.settings.require("supabase_url")
    for user_id in created:
        await env.http.delete(f"{base}/auth/v1/admin/users/{user_id}",
                              headers={"apikey": service_key, "Authorization": f"Bearer {service_key}"})


async def user_id_of(env: LiveEnv, email: str) -> uuid.UUID:
    row = await env.pool.fetchrow("SELECT id FROM auth.users WHERE email = $1", email)
    assert row is not None, "the demo user should exist in Supabase Auth"
    return uuid.UUID(str(row["id"]))


async def test_feature_is_off_unless_enabled(api_off: str) -> None:
    async with httpx.AsyncClient(base_url=api_off, timeout=30) as c:
        resp = await c.post("/api/v1/demo/session", json={})
    assert resp.status_code == 404


async def test_a_visitor_gets_a_working_view_only_login(
    env: LiveEnv, api_on: str, cleanup: list[uuid.UUID]
) -> None:
    async with httpx.AsyncClient(base_url=api_on, timeout=60) as c:
        resp = await c.post("/api/v1/demo/session", json={})
        assert resp.status_code == 200, resp.text
        assert resp.headers["cache-control"] == "no-store"
        creds = resp.json()
        cleanup.append(await user_id_of(env, creds["email"]))
        assert creds["expires_in_hours"] == env.settings.demo_account_ttl_hours
        assert len(creds["password"]) >= 12

        # The credentials work against the real Supabase Auth password grant.
        service_key = env.settings.require("supabase_service_role_key")
        grant = await env.http.post(
            f"{env.settings.require('supabase_url')}/auth/v1/token?grant_type=password",
            headers={"apikey": service_key}, json={"email": creds["email"], "password": creds["password"]})
        assert grant.status_code == 200, grant.text
        headers = {"Authorization": f"Bearer {grant.json()['access_token']}"}

        me = await c.get("/api/v1/me", headers=headers)
        assert me.status_code == 200 and me.json()["role"] == "SECURITY_AUDITOR"
        assert (await c.get("/api/v1/incidents?limit=1", headers=headers)).status_code == 200  # can read

        # ...and cannot do anything that acts: every mutating route refuses a view-only role.
        for path, body in (("/api/v1/trigger/sqli-probe", None), ("/api/v1/trigger/feed-incident", {"source": "threatfox"}),
                           (f"/api/v1/incidents/{uuid.uuid4()}/investigate", None),
                           (f"/api/v1/actions/{uuid.uuid4()}/approve", None)):
            assert (await c.post(path, json=body, headers=headers)).status_code == 403, path
        assert (await c.delete(f"/api/v1/incidents/{uuid.uuid4()}", headers=headers)).status_code == 403

    # The account was registered with exactly the fixed view-only role.
    assert await env.pool.fetchval(
        "SELECT role::text FROM soc_members WHERE user_id = $1", cleanup[0]) == "SECURITY_AUDITOR"
    assert await env.pool.fetchval(
        "SELECT raw_app_meta_data->>'demo' FROM auth.users WHERE id = $1", cleanup[0]) == "true"


async def test_each_address_is_limited_per_hour(env: LiveEnv, api_on: str, cleanup: list[uuid.UUID]) -> None:
    async with httpx.AsyncClient(base_url=api_on, timeout=60) as c:
        for _ in range(2):
            ok = await c.post("/api/v1/demo/session", json={})
            assert ok.status_code == 200, ok.text
            cleanup.append(await user_id_of(env, ok.json()["email"]))
        third = await c.post("/api/v1/demo/session", json={})
    assert third.status_code == 429
    assert "try again later" in third.json()["detail"].lower()


async def test_demo_accounts_expire(env: LiveEnv, api_on: str, cleanup: list[uuid.UUID]) -> None:
    async with httpx.AsyncClient(base_url=api_on, timeout=60) as c:
        resp = await c.post("/api/v1/demo/session", json={})
    assert resp.status_code == 200, resp.text
    user_id = await user_id_of(env, resp.json()["email"])
    cleanup.append(user_id)

    # Age this one account past the lifetime, then run the janitor's purge with the real settings.
    await env.pool.execute("UPDATE auth.users SET created_at = now() - interval '3 days' WHERE id = $1", user_id)
    assert await purge_expired(env.settings, env.pool, env.http) >= 1
    assert await env.pool.fetchval("SELECT count(*) FROM auth.users WHERE id = $1", user_id) == 0
    assert await env.pool.fetchval("SELECT count(*) FROM soc_members WHERE user_id = $1", user_id) == 0


async def test_refuses_when_at_capacity(env: LiveEnv, api_full: str, cleanup: list[uuid.UUID]) -> None:
    before = await env.pool.fetchval("SELECT count(*) FROM auth.users")
    async with httpx.AsyncClient(base_url=api_full, timeout=60) as c:
        resp = await c.post("/api/v1/demo/session", json={})
    assert resp.status_code == 503
    assert await env.pool.fetchval("SELECT count(*) FROM auth.users") == before  # nothing was created


async def test_verification_is_required_once_configured(
    env: LiveEnv, api_captcha: str, cleanup: list[uuid.UUID]
) -> None:
    before = await env.pool.fetchval("SELECT count(*) FROM auth.users")
    async with httpx.AsyncClient(base_url=api_captcha, timeout=60) as c:
        resp = await c.post("/api/v1/demo/session", json={})
        assert resp.status_code == 400
        assert (await c.post("/api/v1/demo/session", json={"unexpected": 1})).status_code == 422
    assert await env.pool.fetchval("SELECT count(*) FROM auth.users") == before
