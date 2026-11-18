"""Public endpoint that hands a visitor a temporary, read-only demo login (see app.demo.service).

Unauthenticated by design, so it is guarded in depth: off unless DEMO_SIGNUP_ENABLED, optional Cloudflare
Turnstile, a per-address hourly cap, a ceiling on live demo accounts, and a fixed view-only role.
"""

from __future__ import annotations

from typing import Any

import asyncpg
import httpx
from fastapi import APIRouter, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from app.demo.service import DemoError, client_ip, create_demo_account, verify_turnstile

router = APIRouter(prefix="/api/v1/demo", tags=["demo"])


class DemoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    turnstile_token: str | None = Field(default=None, max_length=2048)


class DemoResponse(BaseModel):
    email: str
    password: str
    expires_in_hours: int


@router.post("/session", response_model=DemoResponse)
async def create_session(body: DemoRequest, request: Request, response: Response) -> Any:
    state = request.app.state
    s = state.settings
    if not s.demo_signup_enabled:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    ip = client_ip(request)
    http: httpx.AsyncClient = state.http
    pool: asyncpg.Pool[asyncpg.Record] = state.pool
    try:
        await verify_turnstile(s, http, body.turnstile_token, ip)
        key = f"demo:ip:{ip}"
        count = await state.redis.incr(key)
        if count == 1:
            await state.redis.expire(key, 3600)
        if count > s.demo_per_ip_per_hour:
            raise DemoError(429, "Too many demo logins requested from your network. Please try again later.")
        session = await create_demo_account(s, pool, http)
    except DemoError as exc:
        raise HTTPException(exc.status, exc.message) from None
    response.headers["Cache-Control"] = "no-store"  # the response carries a password
    return DemoResponse(email=session.email, password=session.password, expires_in_hours=session.expires_in_hours)
