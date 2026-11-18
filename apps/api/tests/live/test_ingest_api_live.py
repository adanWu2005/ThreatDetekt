"""POST /api/v1/ingest/logs against the real app, real Postgres and real Redis (PRD 3.2, 5.7).

Source addresses are real public hosts (current Tor exit nodes, a currently listed Feodo C2).
The request fields (URI, User-Agent) are the stimulus under test.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import pytest_asyncio
from ingestor.forwarder import compute_signature

from app.ingest.signature import SIGNATURE_HEADER, TIMESTAMP_HEADER
from tests.live.server import running_api
from tests.live.support import LiveEnv, feodo_c2_records, tor_exit_nodes

pytestmark = pytest.mark.live
SQLI = "/search?id=1'%20OR%201=1--"


@pytest.fixture(scope="module")
def api_url() -> Iterator[str]:
    with running_api(auto_investigate=False) as url:
        yield url


@pytest_asyncio.fixture
async def http() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(timeout=60) as client:
        yield client


@pytest_asyncio.fixture
async def secret(env: LiveEnv) -> str:
    return env.settings.require("ingest_hmac_secret")


@pytest_asyncio.fixture
async def ips() -> list[str]:
    nodes = await tor_exit_nodes(40)
    return nodes[10:]  # real public addresses, away from those other tests use


async def purge(env: LiveEnv, *addresses: str) -> None:
    await env.pool.execute("DELETE FROM security_logs WHERE source_ip = ANY($1::inet[])", list(addresses))
    await env.pool.execute("DELETE FROM incidents WHERE primary_ioc = ANY($1::text[])", list(addresses))


def web_event(ip: str, *, when: datetime | None = None, uri: str = SQLI, ua: str = "Mozilla/5.0",
              event_id: str | None = None) -> dict[str, Any]:
    return {"source_type": "nginx_honeypot", "observed_at": (when or datetime.now(UTC)).isoformat(),
            "event_id": event_id or uuid.uuid4().hex, "source_ip": ip, "target_host": "soc-honeypot",
            "http_method": "GET", "request_uri": uri, "user_agent": ua, "raw_payload": {"status": 200}}


def signed(secret: str, body: bytes, ts: int | None = None) -> dict[str, str]:
    stamp = str(ts if ts is not None else int(time.time()))
    return {"Content-Type": "application/json", TIMESTAMP_HEADER: stamp,
            SIGNATURE_HEADER: compute_signature(secret, stamp, body)}


async def send(http: httpx.AsyncClient, url: str, secret: str, events: list[dict[str, Any]]) -> dict[str, Any]:
    body = json.dumps({"events": events}).encode()
    resp = await http.post(f"{url}/api/v1/ingest/logs", content=body, headers=signed(secret, body))
    assert resp.status_code == 200, resp.text
    out: dict[str, Any] = resp.json()
    return out


# ---------------------------------------------------------------- authentication (PRD 5.7)


async def test_unsigned_and_badly_signed_requests_are_rejected_and_store_nothing(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str, ips: list[str]
) -> None:
    ip = ips[0]
    await purge(env, ip)
    body = json.dumps({"events": [web_event(ip)]}).encode()
    url = f"{api_url}/api/v1/ingest/logs"
    attempts = {
        "no signature": {"Content-Type": "application/json"},
        "wrong signature": {**signed(secret, body), SIGNATURE_HEADER: "sha256=" + "0" * 64},
        "other secret": signed("not-the-secret-" + secret, body),
        "stale timestamp": signed(secret, body, ts=int(time.time()) - 3600),
        "future timestamp": signed(secret, body, ts=int(time.time()) + 3600),
    }
    for name, headers in attempts.items():
        resp = await http.post(url, content=body, headers=headers)
        assert resp.status_code == 401, name
        assert resp.json() == {"detail": "Invalid signature"}, name  # identical for every failure reason
    tampered = await http.post(url, content=body.replace(b"GET", b"PUT"), headers=signed(secret, body))
    assert tampered.status_code == 401
    assert await env.pool.fetchval("SELECT count(*) FROM security_logs WHERE source_ip = $1::inet", ip) == 0


async def test_oversize_and_malformed_bodies(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str, ips: list[str]
) -> None:
    url = f"{api_url}/api/v1/ingest/logs"
    big = b'{"events":[' + b" " * (env.settings.ingest_max_body_bytes + 10) + b"]}"
    assert (await http.post(url, content=big, headers=signed(secret, big))).status_code == 413

    bad = json.dumps({"events": [web_event(ips[1]) | {"source_ip": "1.1.1.1; DROP TABLE incidents"}]}).encode()
    resp = await http.post(url, content=bad, headers=signed(secret, bad))
    assert resp.status_code == 422
    assert "DROP TABLE" not in resp.text  # validation errors never echo attacker input

    many = json.dumps({"events": [web_event(ips[1]) for _ in range(env.settings.ingest_max_events + 1)]}).encode()
    assert (await http.post(url, content=many, headers=signed(secret, many))).status_code == 413
    unknown = json.dumps({"events": [web_event(ips[1]) | {"admin": True}]}).encode()
    assert (await http.post(url, content=unknown, headers=signed(secret, unknown))).status_code == 422


# ---------------------------------------------------------------- detection, storage, idempotency


async def test_sql_injection_creates_a_high_incident_and_resend_is_idempotent(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str, ips: list[str]
) -> None:
    ip = ips[2]
    await purge(env, ip)
    try:
        event = web_event(ip, event_id="idempotency-" + uuid.uuid4().hex)
        first = await send(http, api_url, secret, [event])
        assert first["stored"] == 1 and first["incidents_created"] == 1
        result = first["results"][0]
        assert "web_sqli_tautology" in result["rules"] and result["severity"] == "HIGH"

        inc = await env.pool.fetchrow(
            "SELECT title, severity::text AS severity, status::text AS status, primary_ioc, ioc_type, target_asset "
            "FROM incidents WHERE id = $1", uuid.UUID(result["incident_id"]))
        assert inc is not None and inc["primary_ioc"] == ip and inc["ioc_type"] == "ip"
        assert inc["severity"] == "HIGH" and inc["status"] == "OPEN" and "sql injection" in inc["title"].lower()
        assert "OR 1=1" not in inc["title"]  # attacker text is never copied into the title
        row = await env.pool.fetchrow(
            "SELECT detection, fingerprint, host(source_ip) AS ip FROM security_logs WHERE incident_id = $1",
            uuid.UUID(result["incident_id"]))
        assert row is not None and row["fingerprint"] and "web_sqli_tautology" in row["detection"]["rules"]

        again = await send(http, api_url, secret, [event])  # a retried batch must not duplicate anything
        assert again["stored"] == 0 and again["duplicates"] == 1 and again["incidents_created"] == 0
        assert await env.pool.fetchval("SELECT count(*) FROM security_logs WHERE source_ip = $1::inet", ip) == 1
        assert await env.pool.fetchval("SELECT count(*) FROM incidents WHERE primary_ioc = $1", ip) == 1
    finally:
        await purge(env, ip)


async def test_benign_request_is_stored_without_an_incident(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str, ips: list[str]
) -> None:
    ip = ips[3]
    await purge(env, ip)
    try:
        out = await send(http, api_url, secret, [web_event(ip, uri="/", ua="curl/8.4.0")])
        assert out["stored"] == 1 and out["incidents_created"] == 0
        assert out["results"][0]["incident_id"] is None and out["results"][0]["rules"] == []
    finally:
        await purge(env, ip)


# ---------------------------------------------------------------- correlation (PRD 3.2)


async def test_sliding_window_correlation_by_ip(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str, ips: list[str]
) -> None:
    ip, other = ips[4], ips[5]
    await purge(env, ip, other)
    t0 = datetime.now(UTC) - timedelta(hours=3)
    try:
        out = await send(http, api_url, secret, [
            web_event(ip, when=t0),
            web_event(ip, when=t0 + timedelta(minutes=10), uri="/?f=../../../../etc/passwd"),
            web_event(ip, when=t0 + timedelta(minutes=35)),   # 25 min after the newest event: sliding window
            web_event(ip, when=t0 + timedelta(minutes=80)),   # 45 min gap: a new incident
            web_event(other, when=t0 + timedelta(minutes=11)),  # different attacker: its own incident
        ])
        by_ip = await env.pool.fetch(
            "SELECT incident_id, observed_at FROM security_logs WHERE source_ip = $1::inet ORDER BY observed_at", ip)
        ids = [r["incident_id"] for r in by_ip]
        assert ids[0] == ids[1] == ids[2] and ids[3] != ids[0] and None not in ids
        other_id = await env.pool.fetchval("SELECT incident_id FROM security_logs WHERE source_ip = $1::inet", other)
        assert other_id not in ids
        assert out["incidents_created"] == 3 and out["incidents_updated"] == 2
        # severity only ever ratchets up: path traversal (HIGH) joined a HIGH incident
        sev = await env.pool.fetchval("SELECT severity::text FROM incidents WHERE id = $1", ids[0])
        assert sev == "HIGH"
    finally:
        await purge(env, ip, other)


async def test_correlation_by_actor_user_across_addresses(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str, ips: list[str]
) -> None:
    a, b = ips[6], ips[7]
    await purge(env, a, b)
    now = datetime.now(UTC)

    def login(ip: str, minutes: int) -> dict[str, Any]:
        return {"source_type": "auth_log", "observed_at": (now - timedelta(minutes=minutes)).isoformat(),
                "event_id": uuid.uuid4().hex, "source_ip": ip, "target_host": "soc-honeypot",
                "actor_user": "root", "raw_payload": {"auth_event": "failed_password", "service": "sshd"}}

    try:
        await send(http, api_url, secret, [login(a, 10), login(b, 5)])
        ids = {r["incident_id"] for r in await env.pool.fetch(
            "SELECT incident_id FROM security_logs WHERE source_ip = ANY($1::inet[])", [a, b])}
        assert len(ids) == 1 and None not in ids  # same username from two addresses: one incident
    finally:
        await purge(env, a, b)


# ---------------------------------------------------------------- threat intelligence cross-match


async def test_listed_c2_address_touching_the_honeypot_becomes_critical(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str
) -> None:
    """Feed record is real (Feodo Tracker); the honeypot request fields are the stimulus."""
    rec = (await feodo_c2_records(1))[0]
    ip = rec["ip_address"]
    await purge(env, ip)
    try:
        feed = {"source_type": "feodo_live", "observed_at": datetime.now(UTC).isoformat(),
                "event_id": f"{ip}:{rec['port']}:{rec['last_online']}", "source_ip": ip,
                "raw_payload": {"feed": "feodo", "threat_type": "botnet_cc", "malware": rec["malware"],
                                "port": rec["port"]}}
        first = await send(http, api_url, secret, [feed])
        assert first["incidents_created"] == 0  # a listing alone is context, not an incident

        out = await send(http, api_url, secret, [web_event(ip, uri="/", ua="curl/8.4.0")])
        res = out["results"][0]
        assert "threat_intel_ip_match" in res["rules"] and res["severity"] == "CRITICAL"
        detection = await env.pool.fetchval(
            "SELECT detection FROM security_logs WHERE incident_id = $1 AND source_type = 'nginx_honeypot'",
            uuid.UUID(res["incident_id"]))
        assert detection["intel"]["ip_feeds"][0]["malware"] == rec["malware"]
    finally:
        await purge(env, ip)


async def test_feed_listing_after_local_activity_pulls_it_into_an_incident(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str
) -> None:
    rec = (await feodo_c2_records(2))[-1]
    ip = rec["ip_address"]
    await purge(env, ip)
    try:
        local = await send(http, api_url, secret, [web_event(ip, uri="/", ua="curl/8.4.0")])
        assert local["incidents_created"] == 0  # harmless request, nothing known about the address yet
        feed = {"source_type": "feodo_live", "observed_at": datetime.now(UTC).isoformat(),
                "event_id": f"{ip}:{rec['port']}:{rec['last_online']}:late", "source_ip": ip,
                "raw_payload": {"feed": "feodo", "threat_type": "botnet_cc", "malware": rec["malware"]}}
        out = await send(http, api_url, secret, [feed])
        assert out["incidents_created"] == 1 and out["results"][0]["severity"] == "CRITICAL"
        linked = await env.pool.fetchval(
            "SELECT count(*) FROM security_logs WHERE source_ip = $1::inet AND incident_id IS NOT NULL", ip)
        assert linked == 2  # the earlier harmless request now belongs to the incident
    finally:
        await purge(env, ip)


# ---------------------------------------------------------------- LLM triage (Haiku)


async def test_llm_triage_runs_only_when_no_rule_matches_and_is_cached(
    env: LiveEnv, api_url: str, http: httpx.AsyncClient, secret: str, ips: list[str]
) -> None:
    if not env.settings.has("anthropic_api_key"):
        pytest.skip("ANTHROPIC_API_KEY not set")
    ip = ips[8]
    await purge(env, ip)
    uri = f"/api/v2/internal/export?format=csv&limit=100000&nonce={uuid.uuid4().hex}"
    try:
        out = await send(http, api_url, secret, [
            web_event(ip, uri="/", ua="curl/8.4.0"),                       # trivial: never sent to the model
            web_event(ip, uri=uri, ua="python-requests/2.31"),             # no rule matches: triaged
            web_event(ip, uri=SQLI),                                       # rule matches: the model is not asked
        ])
        by_uri = {r["request_uri"]: r["detection"] for r in await env.pool.fetch(
            "SELECT request_uri, detection FROM security_logs WHERE source_ip = $1::inet", ip)}
        assert by_uri["/"]["triage"]["status"] == "skipped_trivial"
        assert by_uri[uri]["triage"]["status"] in {"classified", "cached", "skipped_budget"}
        if by_uri[uri]["triage"]["status"] == "classified":
            verdict = by_uri[uri]["triage"]["verdict"]
            assert verdict["category"] and verdict["severity"] in {"LOW", "MEDIUM", "HIGH"} and verdict["reason"]
        assert "triage" not in by_uri[SQLI]  # deterministic hit: no model call, severity stays rule-derived
        assert sum(out["triage"].values()) == 2
    finally:
        await purge(env, ip)
