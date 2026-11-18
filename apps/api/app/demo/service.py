"""Self-service, read-only, expiring demo accounts for people who want to look around (e.g. recruiters).

A visitor asks for a demo login; the server creates a real Supabase Auth user with a random password,
registers it as SECURITY_AUDITOR (view-only: it can never approve, trigger or investigate) and marks it
`app_metadata.demo = true` so a janitor can delete it after `demo_account_ttl_hours`. The service-role key
is used here, on the server only. Nothing about the demo data is faked: the account sees the same real
incidents as any other member.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import secrets
import uuid
from dataclasses import dataclass

import asyncpg
import httpx
from fastapi import Request

from app.config import Settings

log = logging.getLogger(__name__)

DEMO_ROLE = "SECURITY_AUDITOR"  # fixed in code: a demo account can never be anything but view-only
JANITOR_INTERVAL_SECONDS = 600


class DemoError(Exception):
    """A refusal with an HTTP status and a message that is safe to show to the visitor."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class DemoSession:
    email: str
    password: str
    expires_in_hours: int


def client_ip(request: Request) -> str:
    """The visitor's address for rate limiting. Behind the production proxy chain the edge (Caddy) sets
    X-Real-IP from the TCP peer, overwriting anything the client sent; elsewhere fall back to the peer."""
    raw = request.headers.get("x-real-ip", "").strip()
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return request.client.host if request.client else "unknown"


def _admin_headers(settings: Settings) -> dict[str, str]:
    key = settings.require("supabase_service_role_key")
    return {"apikey": key, "Authorization": f"Bearer {key}"}


async def verify_turnstile(settings: Settings, http: httpx.AsyncClient, token: str | None, ip: str) -> None:
    """Cloudflare Turnstile check. Skipped only when no secret is configured; once configured, required."""
    if not settings.has("turnstile_secret_key"):
        return
    if not token:
        raise DemoError(400, "Please complete the verification check and try again.")
    form = {"secret": settings.require("turnstile_secret_key"), "response": token}
    if ip != "unknown":
        form["remoteip"] = ip
    try:
        resp = await http.post(settings.turnstile_verify_url, data=form, timeout=10)
        ok = resp.status_code == 200 and resp.json().get("success") is True
    except (httpx.HTTPError, ValueError):
        raise DemoError(502, "The verification service is unavailable. Please try again shortly.") from None
    if not ok:
        raise DemoError(400, "Verification failed. Please try again.")


async def purge_expired(settings: Settings, pool: asyncpg.Pool[asyncpg.Record], http: httpx.AsyncClient) -> int:
    """Delete demo users older than the TTL (their soc_members row goes with them: ON DELETE CASCADE)."""
    base = settings.require("supabase_url")
    rows = await pool.fetch(
        "SELECT id FROM auth.users WHERE raw_app_meta_data->>'demo' = 'true' "
        "AND created_at < now() - make_interval(hours => $1)", settings.demo_account_ttl_hours)
    removed = 0
    for row in rows:
        resp = await http.delete(
            f"{base}/auth/v1/admin/users/{row['id']}", headers=_admin_headers(settings), timeout=20)
        if resp.status_code in (200, 204, 404):
            removed += 1
        else:
            log.warning("demo purge: could not delete a demo user (HTTP %s)", resp.status_code)
    return removed


async def create_demo_account(
    settings: Settings, pool: asyncpg.Pool[asyncpg.Record], http: httpx.AsyncClient
) -> DemoSession:
    base = settings.require("supabase_url")
    await purge_expired(settings, pool, http)
    active = int(await pool.fetchval("SELECT count(*) FROM auth.users WHERE raw_app_meta_data->>'demo' = 'true'"))
    if active >= settings.demo_max_active:
        raise DemoError(503, "The demo is at capacity right now. Please try again later.")

    email = f"demo-{secrets.token_hex(4)}@{settings.demo_email_domain}"
    password = secrets.token_urlsafe(12)
    try:
        created = await http.post(
            f"{base}/auth/v1/admin/users", headers=_admin_headers(settings), timeout=20,
            json={"email": email, "password": password, "email_confirm": True, "app_metadata": {"demo": True}})
    except httpx.HTTPError:
        raise DemoError(502, "Could not create a demo login right now. Please try again shortly.") from None
    if created.status_code not in (200, 201):
        log.error("demo signup: Supabase refused user creation (HTTP %s)", created.status_code)
        raise DemoError(502, "Could not create a demo login right now. Please try again shortly.")
    user_id = uuid.UUID(created.json()["id"])
    try:
        await pool.execute(
            "INSERT INTO soc_members (user_id, email, role) VALUES ($1, $2, $3::soc_role)",
            user_id, email, DEMO_ROLE)
    except Exception:
        await http.delete(f"{base}/auth/v1/admin/users/{user_id}", headers=_admin_headers(settings), timeout=20)
        raise
    return DemoSession(email=email, password=password, expires_in_hours=settings.demo_account_ttl_hours)


async def janitor(settings: Settings, pool: asyncpg.Pool[asyncpg.Record], http: httpx.AsyncClient) -> None:
    """Background loop: keep demo accounts from outliving their TTL even when nobody signs up."""
    while True:
        try:
            removed = await purge_expired(settings, pool, http)
            if removed:
                log.info("demo purge: removed %d expired demo account(s)", removed)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("demo purge failed; will retry")
        await asyncio.sleep(JANITOR_INTERVAL_SECONDS)
