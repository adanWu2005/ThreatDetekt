"""Live feed collectors: real DShield / ThreatFox / URLhaus / Feodo / CISA KEV responses, no fixtures."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import AsyncIterator

import httpx
import pytest
import pytest_asyncio

from ingestor.collectors import feeds
from ingestor.config import USER_AGENT, Settings

pytestmark = pytest.mark.live
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@pytest_asyncio.fixture
async def http() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(timeout=60, headers={"User-Agent": USER_AGENT}) as client:
        yield client


def _abusech_key() -> str:
    s = Settings()
    if s.abusech_auth_key is None:
        pytest.skip("ABUSECH_AUTH_KEY not set (free key from auth.abuse.ch)")
    return s.abusech_auth_key.get_secret_value()


def _assert_public(event: dict[str, object]) -> None:
    ip = event.get("source_ip")
    if ip is not None:
        assert ipaddress.ip_address(str(ip)).is_global, f"feed event carries a non-public source_ip: {ip}"


async def test_dshield_top_attack_sources(http: httpx.AsyncClient) -> None:
    events = await feeds.fetch_dshield(http, limit=25)
    assert events, "DShield returned no attack sources"
    for e in events:
        assert e["source_type"] == "dshield_live" and e["source_ip"]
        _assert_public(e)
        assert e["raw_payload"]["reports"] > 0


async def test_threatfox_recent_iocs(http: httpx.AsyncClient) -> None:
    events = await feeds.fetch_threatfox(http, _abusech_key(), lookback_minutes=24 * 60)
    assert events, "ThreatFox returned no IoCs for the last day"
    kinds = {e["raw_payload"]["ioc_type"] for e in events}
    assert kinds & {"ip:port", "domain", "url", "sha256_hash"}
    for e in events:
        assert e["source_type"] == "threatfox_live" and e["event_id"]
        _assert_public(e)  # private addresses listed by malware authors must not become source_ip
        if e["raw_payload"]["ioc_type"] == "ip:port" and "source_ip" in e:
            assert e["raw_payload"]["ioc"].startswith(e["source_ip"] + ":")
        if "file_hash_sha256" in e:
            assert re.fullmatch(r"[0-9a-f]{64}", e["file_hash_sha256"])


async def test_urlhaus_recent_malware_urls(http: httpx.AsyncClient) -> None:
    events = await feeds.fetch_urlhaus(http, _abusech_key(), lookback_minutes=24 * 60)
    assert events, "URLhaus returned no recent URLs"
    for e in events:
        assert e["source_type"] == "urlhaus_live" and e["request_uri"].startswith(("http://", "https://"))
        _assert_public(e)


async def test_feodo_botnet_c2_blocklist(http: httpx.AsyncClient) -> None:
    events = await feeds.fetch_feodo(http)
    if not events:
        pytest.skip("Feodo Tracker currently lists no C2 servers")
    for e in events:
        assert e["source_type"] == "feodo_live" and e["raw_payload"]["threat_type"] == "botnet_cc"
        _assert_public(e)


async def test_cisa_kev_recent_additions(http: httpx.AsyncClient) -> None:
    events = await feeds.fetch_kev(http, lookback_days=365)
    assert events
    for e in events:
        assert CVE_RE.fullmatch(e["cve_id"]) and e["raw_payload"]["required_action"]


async def test_feed_event_ids_are_stable_across_polls(http: httpx.AsyncClient) -> None:
    """Polling twice must yield the same ids, so the API can de-duplicate (no event storm every 60s)."""
    first = await feeds.fetch_dshield(http, limit=10)
    second = await feeds.fetch_dshield(http, limit=10)
    assert {e["event_id"] for e in first} & {e["event_id"] for e in second}


def test_missing_credentials_fail_loudly_at_startup() -> None:
    from ingestor.config import ConfigError

    no_secret = Settings(_env_file=None, collectors="dshield", ingest_hmac_secret=None)
    with pytest.raises(ConfigError, match="INGEST_HMAC_SECRET"):
        no_secret.validate_for_run()
    no_key = Settings(_env_file=None, collectors="threatfox", ingest_hmac_secret="x" * 32,
                      abusech_auth_key=None)
    with pytest.raises(ConfigError, match="ABUSECH_AUTH_KEY"):
        no_key.validate_for_run()
    with pytest.raises(ConfigError, match="AUTH_LOG_PATH"):
        Settings(_env_file=None, collectors="authlog", ingest_hmac_secret="x" * 32).validate_for_run()
    with pytest.raises(ConfigError, match="unknown collector"):
        Settings(_env_file=None, collectors="nonsense", ingest_hmac_secret="x" * 32).validate_for_run()
