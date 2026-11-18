"""Async clients for the real threat-intelligence APIs. No keys in URLs; no redirects followed;
inputs are validated by callers (app.security.validators) before these are reached."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any

import httpx

from app.config import MissingConfigError, Settings
from app.knowledge.kev import CISA_KEV_URL
from app.osint.infra import (
    DailyQuota,
    NotConfigured,
    OsintCache,
    RateLimited,
    RateLimiter,
    RedisClient,
    UpstreamError,
)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
GREYNOISE_URL = "https://api.greynoise.io/v3/community/{ip}"
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
VT_BASE = "https://www.virustotal.com/api/v3"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_BASE = "https://urlhaus-api.abuse.ch/v1"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_INDEX_KEY = "osint:kev:index"
KEV_LOADED_KEY = "osint:kev:loaded"


def make_http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(20.0, connect=10.0),
        follow_redirects=False,  # never let an upstream bounce us to an internal address
        headers={"User-Agent": "threatdetekt/0.1"},
    )


async def request_json(
    http: httpx.AsyncClient,
    service: str,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    not_found_ok: bool = False,
) -> tuple[int, Any]:
    """One upstream call with bounded retries. Returns (status, json). 404 only if not_found_ok."""
    last = "no response"
    for attempt in range(3):
        try:
            resp = await http.request(
                method, url, headers=headers, params=params, data=data, json=json_body
            )
        except httpx.HTTPError as exc:
            last = type(exc).__name__
            await asyncio.sleep(1 + attempt)
            continue
        if resp.status_code == 404 and not_found_ok:
            return 404, None
        if resp.status_code == 429:
            retry_after = resp.headers.get("retry-after", "")
            if attempt < 2 and retry_after.isdigit() and int(retry_after) <= 20:
                await asyncio.sleep(int(retry_after))
                continue
            raise RateLimited(f"{service}: upstream rate limit (HTTP 429)")
        if resp.status_code >= 500:
            last = f"HTTP {resp.status_code}"
            await asyncio.sleep(1 + attempt)
            continue
        if resp.status_code in (401, 403):
            raise UpstreamError(f"{service}: credentials rejected (HTTP {resp.status_code})")
        if resp.status_code != 200:
            raise UpstreamError(f"{service}: unexpected HTTP {resp.status_code}")
        try:
            return 200, resp.json()
        except json.JSONDecodeError as exc:
            raise UpstreamError(f"{service}: response was not JSON") from exc
    raise UpstreamError(f"{service}: failed after retries ({last})")


class OsintClients:
    def __init__(
        self,
        http: httpx.AsyncClient,
        settings: Settings,
        redis: RedisClient,
        cache: OsintCache,
        limiter: RateLimiter,
        quota: DailyQuota,
    ) -> None:
        self.http = http
        self.settings = settings
        self.redis = redis
        self.cache = cache
        self.limiter = limiter
        self.quota = quota
        self._kev_lock = asyncio.Lock()

    def _key(self, field: str) -> str:
        try:
            return self.settings.require(field)
        except MissingConfigError as exc:
            raise NotConfigured(str(exc)) from exc

    # ---------------------------------------------------------------- IP intelligence
    async def abuseipdb(self, ip: str) -> tuple[dict[str, Any], bool]:
        async def fetch() -> dict[str, Any]:
            key = self._key("abuseipdb_api_key")
            await self.quota.consume("abuseipdb", self.settings.abuseipdb_daily_limit)
            _, body = await request_json(
                self.http, "abuseipdb", "GET", ABUSEIPDB_URL,
                headers={"Key": key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": "90"},
            )
            data: dict[str, Any] = body["data"]
            return data

        return await self.cache.get_or_fetch("ip:abuseipdb", ip, fetch)

    async def greynoise(self, ip: str) -> tuple[dict[str, Any], bool]:
        async def fetch() -> dict[str, Any]:
            headers = {"Accept": "application/json"}
            if self.settings.has("greynoise_api_key"):
                headers["key"] = self.settings.require("greynoise_api_key")
            status, body = await request_json(
                self.http, "greynoise", "GET", GREYNOISE_URL.format(ip=ip),
                headers=headers, not_found_ok=True,
            )
            if status == 404:  # GreyNoise: IP has not been observed scanning the internet
                return {"ip": ip, "seen": False, "noise": False, "riot": False}
            return {**body, "seen": True}

        return await self.cache.get_or_fetch("ip:greynoise", ip, fetch)

    async def internetdb(self, ip: str) -> tuple[dict[str, Any], bool]:
        async def fetch() -> dict[str, Any]:
            status, body = await request_json(
                self.http, "shodan_internetdb", "GET", INTERNETDB_URL.format(ip=ip),
                not_found_ok=True,
            )
            if status == 404:
                return {"ip": ip, "seen": False, "ports": [], "cpes": [], "vulns": [],
                        "hostnames": [], "tags": []}
            return {**body, "seen": True}

        return await self.cache.get_or_fetch("ip:shodan", ip, fetch)

    # ---------------------------------------------------------------- file / URL / domain
    async def virustotal(self, kind: str, indicator: str) -> tuple[dict[str, Any], bool]:
        if kind == "sha256":
            path = f"/files/{indicator}"
        elif kind == "domain":
            path = f"/domains/{indicator}"
        else:  # VT identifies URLs by unpadded url-safe base64
            url_id = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
            path = f"/urls/{url_id}"

        async def fetch() -> dict[str, Any]:
            key = self._key("virustotal_api_key")
            await self.quota.consume("virustotal", self.settings.virustotal_daily_limit)
            await self.limiter.acquire(
                "virustotal", limit=self.settings.virustotal_requests_per_minute, window_seconds=60
            )
            status, body = await request_json(
                self.http, "virustotal", "GET", VT_BASE + path,
                headers={"x-apikey": key}, not_found_ok=True,
            )
            if status == 404:
                return {"found": False}
            return {"found": True, "attributes": body["data"]["attributes"]}

        return await self.cache.get_or_fetch(f"vt:{kind}", indicator, fetch)

    async def threatfox(self, kind: str, indicator: str) -> tuple[dict[str, Any], bool]:
        async def fetch() -> dict[str, Any]:
            key = self._key("abusech_auth_key")
            payload: dict[str, Any]
            if kind == "sha256":
                payload = {"query": "search_hash", "hash": indicator}
            else:
                payload = {"query": "search_ioc", "search_term": indicator,
                           "exact_match": kind == "url"}
            _, body = await request_json(
                self.http, "threatfox", "POST", THREATFOX_URL,
                headers={"Auth-Key": key}, json_body=payload,
            )
            status = body.get("query_status")
            if status == "ok":
                return {"found": True, "iocs": body.get("data", [])[:10]}
            if status in ("no_result", "illegal_search_term", "illegal_hash"):
                return {"found": False, "query_status": status}
            raise UpstreamError(f"threatfox: query_status={status}")

        return await self.cache.get_or_fetch(f"threatfox:{kind}", indicator, fetch)

    async def urlhaus(self, kind: str, indicator: str) -> tuple[dict[str, Any], bool]:
        endpoint, field = {
            "sha256": ("payload", "sha256_hash"),
            "url": ("url", "url"),
            "domain": ("host", "host"),
        }[kind]

        async def fetch() -> dict[str, Any]:
            key = self._key("abusech_auth_key")
            _, body = await request_json(
                self.http, "urlhaus", "POST", f"{URLHAUS_BASE}/{endpoint}/",
                headers={"Auth-Key": key}, data={field: indicator},
            )
            status = body.get("query_status")
            if status == "ok":
                body.pop("query_status", None)
                if isinstance(body.get("urls"), list):
                    body["urls"] = body["urls"][:10]
                return {"found": True, **body}
            if status in ("no_results", "invalid_url", "invalid_host", "invalid_sha256_hash"):
                return {"found": False, "query_status": status}
            raise UpstreamError(f"urlhaus: query_status={status}")

        return await self.cache.get_or_fetch(f"urlhaus:{kind}", indicator, fetch)

    # ---------------------------------------------------------------- vulnerabilities
    async def nvd(self, cve_id: str) -> tuple[dict[str, Any], bool]:
        async def fetch() -> dict[str, Any]:
            headers: dict[str, str] = {}
            if self.settings.has("nvd_api_key"):
                headers["apiKey"] = self.settings.require("nvd_api_key")
                limit = 50
            else:
                limit = 5  # NVD public limit without a key: 5 requests / rolling 30s
            await self.limiter.acquire("nvd", limit=limit, window_seconds=30)
            _, body = await request_json(
                self.http, "nvd", "GET", NVD_URL, headers=headers, params={"cveId": cve_id}
            )
            vulns = body.get("vulnerabilities", [])
            if not vulns:
                return {"found": False}
            return {"found": True, "cve": vulns[0]["cve"]}

        return await self.cache.get_or_fetch("cve:nvd", cve_id, fetch)

    async def kev(self, cve_id: str) -> tuple[dict[str, Any] | None, bool]:
        """Look up a CVE in the live CISA KEV catalog (loaded once per TTL into a Redis hash)."""
        cached = bool(await self.redis.exists(KEV_LOADED_KEY))
        if not cached:
            async with self._kev_lock:
                if not await self.redis.exists(KEV_LOADED_KEY):
                    _, catalog = await request_json(self.http, "cisa_kev", "GET", CISA_KEV_URL)
                    mapping = {v["cveID"]: json.dumps(v) for v in catalog["vulnerabilities"]}
                    pipe = self.redis.pipeline()
                    pipe.delete(KEV_INDEX_KEY)
                    pipe.hset(KEV_INDEX_KEY, mapping=mapping)
                    pipe.expire(KEV_INDEX_KEY, self.settings.osint_cache_ttl_seconds)
                    pipe.set(KEV_LOADED_KEY, catalog.get("catalogVersion", "1"),
                             ex=self.settings.osint_cache_ttl_seconds)
                    await pipe.execute()
        raw = await self.redis.hget(KEV_INDEX_KEY, cve_id)
        return (json.loads(raw) if raw else None), cached
