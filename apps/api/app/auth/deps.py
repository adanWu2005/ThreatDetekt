"""FastAPI dependencies: authenticate every request, then enforce SOC role (PRD 5.4)."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import asyncpg
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.jwt import AuthError, verify_supabase_jwt
from app.config import Settings, get_settings

SocRole = Literal["SOC_ADMIN", "INCIDENT_RESPONDER", "SECURITY_AUDITOR"]
_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class SocUser:
    user_id: uuid.UUID
    email: str
    role: SocRole


async def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),  # noqa: B008
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> SocUser:
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing bearer token",
                            headers={"WWW-Authenticate": "Bearer"})
    try:
        claims = await verify_supabase_jwt(creds.credentials, settings)
        user_id = uuid.UUID(str(claims["sub"]))
    except (AuthError, ValueError) as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token",
                            headers={"WWW-Authenticate": "Bearer"}) from exc

    pool: asyncpg.Pool[asyncpg.Record] = request.app.state.pool
    row = await pool.fetchrow(
        "SELECT email, role::text AS role FROM soc_members WHERE user_id = $1", user_id
    )
    if row is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not a registered SOC member")
    return SocUser(user_id=user_id, email=row["email"], role=row["role"])


def require_soc_role(*allowed: SocRole) -> Callable[..., Awaitable[SocUser]]:
    """Dependency factory: `Depends(require_soc_role("SOC_ADMIN", "INCIDENT_RESPONDER"))`."""

    async def checker(user: SocUser = Depends(get_current_user)) -> SocUser:  # noqa: B008
        if user.role not in allowed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Your role may not perform this action")
        return user

    return checker
