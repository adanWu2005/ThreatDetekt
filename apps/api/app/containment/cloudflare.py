"""Real Cloudflare IP Access Rule management (PRD 3.4). Create returns the rule id used for rollback.

Single attempt per call on purpose: retrying a rule-creating POST after a timeout could create a
duplicate rule we would never roll back. The token is only ever sent in the Authorization header.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

from app.config import Settings
from app.security.validators import parse_ip

RULE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ZONE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ALLOWED_MODES = frozenset({"block", "managed_challenge", "challenge", "js_challenge"})
DUPLICATE_RULE_CODES = frozenset({10009})


class CloudflareError(RuntimeError):
    """Cloudflare rejected or could not process the call. Safe to show to analysts."""

    def __init__(self, message: str, *, not_found: bool = False) -> None:
        super().__init__(message)
        self.not_found = not_found


class CloudflareClient:
    def __init__(self, http: httpx.AsyncClient, settings: Settings) -> None:
        self._http = http
        self._base = settings.cloudflare_api_base.rstrip("/")
        token = settings.require("cloudflare_api_token")
        zone = settings.require("cloudflare_zone_id")
        if not ZONE_ID_RE.fullmatch(zone):
            raise CloudflareError("CLOUDFLARE_ZONE_ID must be a 32-character hex zone id")
        self._zone = zone
        self._headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def _rules_url(self) -> str:
        return f"{self._base}/zones/{self._zone}/firewall/access_rules/rules"

    async def _call(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            resp = await self._http.request(method, url, headers=self._headers, json=body,
                                            timeout=httpx.Timeout(20.0, connect=10.0))
        except httpx.HTTPError as exc:
            raise CloudflareError(f"Cloudflare unreachable ({type(exc).__name__})") from None
        try:
            payload: dict[str, Any] = resp.json()
        except ValueError:
            raise CloudflareError(f"Cloudflare returned a non-JSON response (HTTP {resp.status_code})") from None
        if resp.status_code >= 400 or not payload.get("success", False):
            errors = payload.get("errors") or []
            detail = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in errors[:3]) or "unknown error"
            raise CloudflareError(f"Cloudflare error (HTTP {resp.status_code}): {detail}",
                                  not_found=resp.status_code == 404)
        return payload

    async def verify_token(self) -> bool:
        payload = await self._call("GET", f"{self._base}/user/tokens/verify")
        return bool(payload.get("result", {}).get("status") == "active")

    async def block_ip(self, ip: str, *, mode: str, note: str) -> dict[str, Any]:
        """Create an account-visible IP access rule; returns {"rule_id", "mode", "target"}."""
        if mode not in ALLOWED_MODES:
            raise CloudflareError(f"unsupported mode {mode!r}")
        address = parse_ip(ip)
        target = "ip6" if address.version == 6 else "ip"
        payload = await self._call("POST", self._rules_url(), {
            "mode": mode,
            "configuration": {"target": target, "value": str(address)},
            "notes": note[:250],
        })
        rule_id = str(payload.get("result", {}).get("id", ""))
        if not RULE_ID_RE.fullmatch(rule_id):
            raise CloudflareError("Cloudflare did not return a usable rule id")
        return {"rule_id": rule_id, "mode": mode, "target": target, "ip": str(address)}

    async def delete_rule(self, rule_id: str) -> None:
        if not RULE_ID_RE.fullmatch(rule_id):  # never interpolate an unvalidated id into a URL path
            raise CloudflareError("invalid Cloudflare rule id")
        await self._call("DELETE", f"{self._rules_url()}/{rule_id}")

    async def get_rule(self, rule_id: str) -> dict[str, Any] | None:
        if not RULE_ID_RE.fullmatch(rule_id):
            raise CloudflareError("invalid Cloudflare rule id")
        try:
            payload = await self._call("GET", f"{self._rules_url()}/{rule_id}")
        except CloudflareError as exc:
            if exc.not_found:
                return None
            raise
        result: dict[str, Any] = payload.get("result", {})
        return result
