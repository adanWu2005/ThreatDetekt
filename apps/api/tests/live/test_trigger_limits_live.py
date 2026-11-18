"""Trigger-bar guard rails: honest failure when the ingestor is absent, and the per-analyst hourly cap."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator

import docker
import httpx
import pytest
import pytest_asyncio
from docker.errors import DockerException

from tests.live.server import running_api
from tests.live.supabase_users import TestUser
from tests.live.support import LiveEnv

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def api_url() -> Iterator[str]:
    with running_api(auto_investigate=False, extra_env={"TRIGGER_WAIT_SECONDS": "4", "TRIGGER_PER_HOUR": "2"}) as url:
        yield url


@pytest_asyncio.fixture
async def client(api_url: str) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(base_url=api_url, timeout=60) as c:
        yield c


def ingestor_running() -> bool:
    try:
        return bool(docker.from_env(timeout=10).containers.list(filters={"name": "telemetry-ingestor"}))
    except DockerException:
        return False


async def test_probe_says_so_when_its_log_line_never_arrives(
    env: LiveEnv, client: httpx.AsyncClient, admin: TestUser
) -> None:
    if ingestor_running():
        pytest.skip("a telemetry-ingestor container is running and would deliver the probe's log line")
    resp = await client.post("/api/v1/trigger/sqli-probe", headers=admin.headers)
    assert resp.status_code == 504, resp.text
    assert "Telemetry collection may be delayed" in resp.json()["detail"]
    # nothing was fabricated on the API side
    assert not await env.pool.fetchval(
        "SELECT count(*) FROM security_logs WHERE source_type = 'nginx_honeypot' AND position($1 in request_uri) > 0",
        resp.json()["detail"].rsplit("Reference: ", 1)[-1].rstrip("."))


async def test_trigger_bar_is_rate_limited_per_analyst(
    env: LiveEnv, client: httpx.AsyncClient, admin: TestUser
) -> None:
    created: list[str] = []
    try:
        statuses = []
        for _ in range(3):
            r = await client.post("/api/v1/trigger/feed-incident", json={"source": "urlhaus"}, headers=admin.headers)
            statuses.append(r.status_code)
            if r.status_code == 200:
                created.append(r.json()["incident_id"])
        assert statuses[:2] != [429, 429] and statuses[2] == 429, statuses
    finally:
        for incident_id in created:
            await env.pool.execute(
                "UPDATE security_logs SET incident_id = NULL WHERE incident_id = $1::uuid AND source_type LIKE '%\\_live'",
                incident_id)
            await env.pool.execute("DELETE FROM incidents WHERE id = $1::uuid", incident_id)
