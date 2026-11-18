"""Live OSINT integration tests (PRD section 6, test 1): real indicators, real APIs, real Redis."""

from __future__ import annotations

import time
import uuid

import pytest

from app.osint.clients import KEV_LOADED_KEY
from app.osint.infra import DailyQuota, QuotaExceeded, RateLimiter
from app.osint.tools import (
    enrich_ip_intelligence,
    inspect_file_hash_or_url,
    lookup_cve_vulnerability,
    query_related_host_logs,
    search_mitre_attack_rag,
)
from tests.live.support import (
    LiveEnv,
    delete_incident,
    feodo_c2_records,
    insert_incident_with_log,
    tor_exit_nodes,
)

pytestmark = pytest.mark.live


async def _clear_ip_cache(env: LiveEnv, ip: str) -> None:
    await env.redis.delete(
        *(f"osint:ip:{src}:{ip}" for src in ("abuseipdb", "greynoise", "shodan"))
    )


async def test_enrich_real_tor_exit_node_then_serves_second_call_from_cache(env: LiveEnv) -> None:
    # Pick a real Tor exit node that Shodan InternetDB actually has data for.
    chosen = None
    for ip in await tor_exit_nodes():
        raw, _ = await env.clients.internetdb(ip)
        if raw["seen"] and raw["ports"]:
            chosen = ip
            break
    assert chosen, "none of the first 25 live Tor exit nodes is indexed by Shodan InternetDB"

    await _clear_ip_cache(env, chosen)
    first = await enrich_ip_intelligence(env.ctx, chosen)
    shodan = first.llm_view["shodan_internetdb"]
    assert shodan["seen"] is True and shodan["ports"], "expected real open-port data from InternetDB"
    assert "greynoise" in first.llm_view  # community API works without a key
    assert first.cached is False

    if env.settings.has("abuseipdb_api_key"):
        score = first.llm_view["abuseipdb"]["abuseConfidenceScore"]
        assert isinstance(score, int) and 0 <= score <= 100
        assert first.llm_view["abuseipdb"]["isTor"] is True
    else:
        assert "abuseipdb" in first.llm_view["unavailable_sources"]  # reported, never faked

    t0 = time.perf_counter()
    second = await enrich_ip_intelligence(env.ctx, chosen)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert second.cached is True, "second lookup must be served entirely from Redis"
    assert second.llm_view["shodan_internetdb"] == shodan
    assert elapsed_ms < 250, f"cache path took {elapsed_ms:.0f} ms"  # no network round trips


async def test_cve_log4shell_from_nvd_and_cisa_kev_then_cache(env: LiveEnv) -> None:
    cve = "CVE-2021-44228"
    await env.redis.delete(f"osint:cve:nvd:{cve}", KEV_LOADED_KEY)

    first = await lookup_cve_vulnerability(env.ctx, cve)
    nvd = first.llm_view["nvd"]
    assert nvd["found"] is True
    assert nvd["cvss"]["base_score"] >= 9.0 and nvd["cvss"]["severity"] == "CRITICAL"
    assert "Log4j" in nvd["description"] or "Log4j2" in nvd["description"]
    assert first.llm_view["cisa_kev"]["actively_exploited"] is True
    assert first.llm_view["cisa_kev"]["requiredAction"]
    assert first.cached is False

    second = await lookup_cve_vulnerability(env.ctx, cve)
    assert second.cached is True
    assert second.llm_view["nvd"] == nvd


async def test_cve_not_in_kev_is_reported_as_such(env: LiveEnv) -> None:
    # CVE-2010-0001 is a real, old, low-profile NVD entry that is not in CISA KEV.
    out = await lookup_cve_vulnerability(env.ctx, "CVE-2010-0001")
    assert out.llm_view["cisa_kev"]["actively_exploited"] is False


async def test_threatintel_hash_url_domain_live(env: LiveEnv) -> None:
    if not env.settings.has("abusech_auth_key"):
        pytest.skip("ABUSECH_AUTH_KEY not set (free key from auth.abuse.ch)")
    # A real, currently listed Feodo C2 server -> look up its IP-bearing URL form via ThreatFox.
    rec = (await feodo_c2_records(1))[0]
    out = await inspect_file_hash_or_url(env.ctx, f"http://{rec['ip_address']}:{rec['port']}/", "url")
    assert "threatfox" in out.llm_view and "urlhaus" in out.llm_view


@pytest.mark.parametrize(
    "query",
    [
        # ATT&CK-style wording (what the tool description asks the model to write)
        "exploit vulnerability in internet-facing web application for initial access",
        # natural-language descriptions of the same web attack
        "SQL injection attack against a public-facing web application login form",
        "attacker injects SQL into a login form of an internet-facing web application",
    ],
)
async def test_rag_maps_web_exploitation_to_t1190(env: LiveEnv, query: str) -> None:
    out = await search_mitre_attack_rag(env.ctx, query)
    ids = [m["id"] for m in out.llm_view["matches"]]
    assert len(ids) == 8
    assert "T1190" in ids, ids
    t1190 = next(m for m in out.llm_view["matches"] if m["id"] == "T1190")
    assert t1190["mitigation"] and 0 < t1190["similarity"] <= 1


async def test_related_logs_finds_real_c2_activity(env: LiveEnv) -> None:
    rec = (await feodo_c2_records(1))[0]
    incident_id = await insert_incident_with_log(
        env.pool, ip=rec["ip_address"], target_host="soc-honeypot", source_type="feodo_live",
        raw_payload=rec, title="live Feodo C2 sighting (test)",
    )
    try:
        out = await query_related_host_logs(env.ctx, rec["ip_address"], 60)
        assert out.llm_view["events"] >= 1
        assert out.llm_view["by_source_type"]["feodo_live"] >= 1
        assert out.llm_view["recent_events"][0]["source_ip"] == rec["ip_address"]
    finally:
        await delete_incident(env.pool, incident_id)


async def test_sliding_window_limiter_enforces_rate_and_queues(env: LiveEnv) -> None:
    limiter = RateLimiter(env.redis)
    name = f"test-{uuid.uuid4().hex}"
    t0 = time.monotonic()
    for _ in range(3):
        await limiter.acquire(name, limit=3, window_seconds=2)
    assert time.monotonic() - t0 < 1.0  # first 3 pass immediately
    await limiter.acquire(name, limit=3, window_seconds=2)  # 4th must wait for the window
    assert time.monotonic() - t0 >= 1.5
    await env.redis.delete(f"ratelimit:{name}")


async def test_daily_quota_hard_stops(env: LiveEnv) -> None:
    quota = DailyQuota(env.redis)
    service = f"test-{uuid.uuid4().hex}"
    await quota.consume(service, 2)
    await quota.consume(service, 2)
    with pytest.raises(QuotaExceeded):
        await quota.consume(service, 2)
