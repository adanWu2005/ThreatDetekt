"""Fixtures and helpers for containment tests: real Docker objects, real DB rows, real Supabase users."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Any

import asyncpg
import docker
import pytest
import pytest_asyncio
from docker.errors import DockerException

from app.agent.repo import insert_pending_actions
from app.agent.schemas import ProposedAction
from app.auth.deps import SocRole
from app.containment.service import ContainmentDeps
from tests.live.supabase_users import TestUser, real_user
from tests.live.support import LiveEnv, insert_incident_with_log, tor_exit_nodes

IMAGE = "alpine:3.20"


@dataclass
class Lab:
    client: Any
    network: Any
    target: Any      # opted in: carries soc.isolatable=true
    unlabeled: Any   # a container containment must refuse to touch


def networks_of(container: Any) -> set[str]:
    container.reload()
    return set((container.attrs["NetworkSettings"]["Networks"] or {}).keys())


@pytest.fixture
def lab() -> Iterator[Lab]:
    try:
        client = docker.from_env(timeout=60)
        client.ping()
    except DockerException:
        pytest.skip("Docker daemon not reachable")
    tag = uuid.uuid4().hex[:8]
    try:
        client.images.get(IMAGE)
    except DockerException:
        client.images.pull(IMAGE)
    network = client.networks.create(f"soc-test-net-{tag}", driver="bridge")
    containers: list[Any] = []
    try:
        target = client.containers.run(
            IMAGE, ["sleep", "3600"], name=f"soc-test-target-{tag}", detach=True,
            network=network.name, labels={"soc.isolatable": "true"})
        unlabeled = client.containers.run(
            IMAGE, ["sleep", "3600"], name=f"soc-test-plain-{tag}", detach=True, network=network.name)
        containers += [target, unlabeled]
        yield Lab(client, network, target, unlabeled)
    finally:
        for c in containers:
            try:
                c.remove(force=True)
            except DockerException:
                pass
        try:
            network.remove()
        except DockerException:
            pass


@pytest_asyncio.fixture
async def deps(env: LiveEnv) -> ContainmentDeps:
    return ContainmentDeps(settings=env.settings, pool=env.pool, http=env.http)


async def _user(env: LiveEnv, role: SocRole) -> AsyncIterator[TestUser]:
    async with real_user(env.settings, env.pool, role) as u:
        yield u


@pytest_asyncio.fixture
async def responder(env: LiveEnv) -> AsyncIterator[TestUser]:
    async for u in _user(env, "INCIDENT_RESPONDER"):
        yield u


@pytest_asyncio.fixture
async def auditor(env: LiveEnv) -> AsyncIterator[TestUser]:
    async for u in _user(env, "SECURITY_AUDITOR"):
        yield u


@pytest_asyncio.fixture
async def admin(env: LiveEnv) -> AsyncIterator[TestUser]:
    async for u in _user(env, "SOC_ADMIN"):
        yield u


async def real_public_ip(index: int = 20) -> str:
    return (await tor_exit_nodes(40))[index]


async def make_incident(env: LiveEnv, *, ip: str, host: str) -> uuid.UUID:
    return await insert_incident_with_log(
        env.pool, ip=ip, target_host=host, source_type="nginx_honeypot", method="GET", uri="/",
        raw_payload={"status": 200}, title="containment test incident")


async def propose(
    pool: asyncpg.Pool[asyncpg.Record], incident_id: uuid.UUID, action_type: str, target: str,
    risk: str = "MEDIUM",
) -> uuid.UUID:
    """Create the row the way the agent does: through the guarded repo function (PENDING_APPROVAL)."""
    created = await insert_pending_actions(pool, incident_id, [ProposedAction(
        action_type=action_type, target=target, risk_level=risk,  # type: ignore[arg-type]
        rationale="containment live test")])
    assert len(created) == 1
    return uuid.UUID(created[0]["id"])


async def audit_events(pool: asyncpg.Pool[asyncpg.Record], action_id: uuid.UUID) -> list[str]:
    rows = await pool.fetch(
        "SELECT event FROM response_action_audit WHERE action_id = $1 ORDER BY created_at, id", action_id)
    return [r["event"] for r in rows]


async def audit_rows(pool: asyncpg.Pool[asyncpg.Record], action_id: uuid.UUID) -> list[dict[str, Any]]:
    return [dict(r) for r in await pool.fetch(
        "SELECT * FROM response_action_audit WHERE action_id = $1 ORDER BY created_at, id", action_id)]
