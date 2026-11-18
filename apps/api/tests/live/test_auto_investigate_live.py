"""A HIGH incident created by ingestion triggers the real AI investigation by itself (PRD 3.3).

Real LLM + real intelligence APIs; skipped without ANTHROPIC_API_KEY. The source address is a
currently listed botnet C2 (abuse.ch Feodo Tracker); the request is the stimulus.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime

import httpx
import pytest
import pytest_asyncio
from ingestor.forwarder import Forwarder

from tests.live.server import running_api
from tests.live.support import LiveEnv, feodo_c2_records

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def api_url() -> Iterator[str]:
    with running_api(auto_investigate=True) as url:
        yield url


@pytest_asyncio.fixture
async def forwarder(env: LiveEnv, api_url: str) -> AsyncIterator[Forwarder]:
    async with httpx.AsyncClient(timeout=60) as http:
        yield Forwarder(http, api_url, env.settings.require("ingest_hmac_secret"))


async def test_high_severity_incident_is_investigated_automatically(env: LiveEnv, forwarder: Forwarder) -> None:
    if not env.settings.has("anthropic_api_key"):
        pytest.skip("ANTHROPIC_API_KEY not set")
    ip = (await feodo_c2_records(1))[0]["ip_address"]
    await env.pool.execute("DELETE FROM security_logs WHERE source_ip = $1::inet", ip)
    await env.pool.execute("DELETE FROM incidents WHERE primary_ioc = $1", ip)
    low = {"source_type": "nginx_honeypot", "observed_at": datetime.now(UTC).isoformat(),
           "event_id": uuid.uuid4().hex, "source_ip": ip, "target_host": "soc-honeypot", "http_method": "GET",
           "request_uri": "/products?id=1'%20OR%201=1--", "user_agent": "Mozilla/5.0", "raw_payload": {"status": 200}}
    try:
        totals = await forwarder.send([low])
        assert totals["incidents_created"] == 1
        incident_id = await env.pool.fetchval("SELECT id FROM incidents WHERE primary_ioc = $1", ip)

        deadline = time.monotonic() + 240
        summary = None
        while time.monotonic() < deadline:
            summary = await env.pool.fetchval("SELECT ai_executive_summary FROM incidents WHERE id = $1", incident_id)
            if summary:
                break
            await asyncio.sleep(3)
        assert summary, "no AI report appeared within 240s of ingestion"

        traces = await env.pool.fetch(
            "SELECT tool_name FROM incident_tool_traces WHERE incident_id = $1 AND tool_name <> 'guardrail_block'",
            incident_id)
        assert 1 <= len(traces) <= env.settings.agent_max_tool_calls
        # the agent may only have proposed; nothing is executed without a human
        assert not await env.pool.fetchval(
            "SELECT count(*) FROM response_actions WHERE incident_id = $1 AND status <> 'PENDING_APPROVAL'", incident_id)
    finally:
        await env.pool.execute("DELETE FROM security_logs WHERE source_ip = $1::inet", ip)
        await env.pool.execute("DELETE FROM incidents WHERE primary_ioc = $1", ip)
