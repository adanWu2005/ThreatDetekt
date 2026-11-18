"""Supabase JWT verification (asymmetric via JWKS, or legacy HS256 shared secret)."""

from __future__ import annotations

import asyncio
from functools import lru_cache
from typing import Any

import jwt
from jwt import PyJWKClient

from app.config import MissingConfigError, Settings

ASYMMETRIC_ALGS = ("ES256", "RS256", "EdDSA")
CLOCK_SKEW_LEEWAY_SECONDS = 10


class AuthError(Exception):
    """Token missing, malformed, expired, or not issued by our Supabase project."""


@lru_cache
def _jwks_client(jwks_url: str) -> PyJWKClient:
    return PyJWKClient(jwks_url, cache_keys=True, lifespan=3600)


async def verify_supabase_jwt(token: str, settings: Settings) -> dict[str, Any]:
    try:
        supabase_url = settings.require("supabase_url").rstrip("/")
    except MissingConfigError as exc:
        raise AuthError("authentication is not configured on the server") from exc
    issuer = f"{supabase_url}/auth/v1"
    try:
        alg = jwt.get_unverified_header(token).get("alg")
        if alg in ASYMMETRIC_ALGS:
            client = _jwks_client(f"{issuer}/.well-known/jwks.json")
            signing_key = await asyncio.to_thread(client.get_signing_key_from_jwt, token)
            key: Any = signing_key.key
        elif alg == "HS256":
            key = settings.require("supabase_jwt_secret")  # legacy projects only
        else:
            raise AuthError("unsupported token algorithm")  # includes alg=none
        claims: dict[str, Any] = jwt.decode(
            token,
            key,
            algorithms=[alg],
            audience="authenticated",
            issuer=issuer,
            options={"require": ["exp", "sub", "aud", "iss"]},
            # Clients' clocks drift by seconds; without leeway a token issued a moment ago fails the
            # `iat` check ("not yet valid") and a user is bounced right after signing in.
            leeway=CLOCK_SKEW_LEEWAY_SECONDS,
        )
    except AuthError:
        raise
    except (jwt.PyJWTError, MissingConfigError) as exc:
        raise AuthError("invalid or expired token") from exc
    return claims
