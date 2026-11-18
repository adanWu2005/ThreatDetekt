"""HITL RBAC over real HTTP with REAL Supabase JWTs (PRD 5.4, section 6 test 4).

A SECURITY_AUDITOR token must get 403 on every state-changing route and leave no side effect; an
INCIDENT_RESPONDER / SOC_ADMIN token executes the real container isolation and can roll it back.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator

import httpx
import pytest
import pytest_asyncio

from tests.live.containment_support import (
    Lab,
    make_incident,
    networks_of,
    propose,
    real_public_ip,
)
from tests.live.server import running_api
from tests.live.supabase_users import TestUser
from tests.live.support import LiveEnv

pytestmark = pytest.mark.live
ISOLATE = "ISOLATE_DOCKER_CONTAINER"
ANY_ID = "00000000-0000-0000-0000-000000000001"


@pytest.fixture(scope="module")
def api_url() -> Iterator[str]:
    with running_api(auto_investigate=False) as url:
        yield url


@pytest_asyncio.fixture
async def client(api_url: str) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(base_url=api_url, timeout=60) as c:
        yield c


async def test_every_state_changing_route_requires_a_token(client: httpx.AsyncClient) -> None:
    routes = [("GET", "/api/v1/actions"), ("GET", f"/api/v1/actions/{ANY_ID}/audit"),
              ("POST", f"/api/v1/actions/{ANY_ID}/approve"), ("POST", f"/api/v1/actions/{ANY_ID}/reject"),
              ("POST", f"/api/v1/actions/{ANY_ID}/rollback"), ("DELETE", f"/api/v1/incidents/{ANY_ID}"),
              ("POST", f"/api/v1/incidents/{ANY_ID}/investigate")]
    for method, path in routes:
        assert (await client.request(method, path)).status_code == 401, (method, path)
        bad = await client.request(method, path, headers={"Authorization": "Bearer not.a.jwt"})
        assert bad.status_code == 401, (method, path)


async def test_security_auditor_is_read_only_and_causes_no_side_effects(
    env: LiveEnv, client: httpx.AsyncClient, lab: Lab, auditor: TestUser, responder: TestUser
) -> None:
    incident_id = await make_incident(env, ip=await real_public_ip(), host=lab.target.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.target.name)
    before = networks_of(lab.target)
    try:
        # reads are allowed for any SOC member
        listed = await client.get("/api/v1/actions", params={"incident_id": str(incident_id)}, headers=auditor.headers)
        assert listed.status_code == 200 and [a["status"] for a in listed.json()] == ["PENDING_APPROVAL"]
        assert (await client.get("/api/v1/incidents", headers=auditor.headers)).status_code == 200
        assert (await client.get(f"/api/v1/actions/{action_id}/audit", headers=auditor.headers)).json()["chain_valid"]

        # every mutation is forbidden
        for method, path in [("POST", f"/api/v1/actions/{action_id}/approve"),
                             ("POST", f"/api/v1/actions/{action_id}/reject"),
                             ("POST", f"/api/v1/actions/{action_id}/rollback"),
                             ("DELETE", f"/api/v1/incidents/{incident_id}"),
                             ("POST", f"/api/v1/incidents/{incident_id}/investigate")]:
            resp = await client.request(method, path, headers=auditor.headers)
            assert resp.status_code == 403, (method, path, resp.text)

        assert await env.pool.fetchval(
            "SELECT status::text FROM response_actions WHERE id = $1", action_id) == "PENDING_APPROVAL"
        assert networks_of(lab.target) == before                       # nothing was isolated
        assert await env.pool.fetchval("SELECT count(*) FROM incidents WHERE id = $1", incident_id) == 1
    finally:
        await env.pool.execute("DELETE FROM security_logs WHERE incident_id = $1", incident_id)
        await env.pool.execute("DELETE FROM incidents WHERE id = $1", incident_id)


async def test_responder_approves_executes_audits_and_rolls_back_over_http(
    env: LiveEnv, client: httpx.AsyncClient, lab: Lab, responder: TestUser
) -> None:
    incident_id = await make_incident(env, ip=await real_public_ip(), host=lab.target.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.target.name)
    before = networks_of(lab.target)
    h = responder.headers
    try:
        approved = await client.post(f"/api/v1/actions/{action_id}/approve", headers=h)
        assert approved.status_code == 200, approved.text
        body = approved.json()
        assert body["status"] == "APPROVED_EXECUTED" and body["approved_by"] == str(responder.soc.user_id)
        assert body["external_reference_id"] == f"docker:{lab.target.id}"
        assert networks_of(lab.target) == set()

        assert (await client.post(f"/api/v1/actions/{action_id}/approve", headers=h)).status_code == 409  # not twice
        assert (await client.delete(f"/api/v1/incidents/{incident_id}", headers=h)).status_code == 409   # still contained

        audit = (await client.get(f"/api/v1/actions/{action_id}/audit", headers=h)).json()
        assert audit["chain_valid"] is True
        assert [e["event"] for e in audit["entries"]] == ["PROPOSED", "APPROVED", "EXECUTED"]
        assert audit["entries"][1]["actor_email"] == responder.soc.email

        rolled = await client.post(f"/api/v1/actions/{action_id}/rollback", headers=h)
        assert rolled.status_code == 200 and rolled.json()["status"] == "ROLLED_BACK"
        assert networks_of(lab.target) == before

        await env.pool.execute("DELETE FROM security_logs WHERE incident_id = $1", incident_id)
        assert (await client.delete(f"/api/v1/incidents/{incident_id}", headers=h)).status_code == 204
    finally:
        await env.pool.execute("DELETE FROM security_logs WHERE incident_id = $1", incident_id)
        await env.pool.execute("DELETE FROM incidents WHERE id = $1", incident_id)


async def test_admin_can_reject_and_malformed_or_unknown_ids_are_handled(
    env: LiveEnv, client: httpx.AsyncClient, lab: Lab, admin: TestUser
) -> None:
    incident_id = await make_incident(env, ip=await real_public_ip(), host=lab.target.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.target.name)
    try:
        h = admin.headers
        assert (await client.post("/api/v1/actions/1;DROP TABLE response_actions/approve", headers=h)).status_code == 422
        assert (await client.post(f"/api/v1/actions/{uuid.uuid4()}/approve", headers=h)).status_code == 404
        too_long = await client.post(f"/api/v1/actions/{action_id}/reject", headers=h, json={"reason": "x" * 600})
        assert too_long.status_code == 422
        rejected = await client.post(f"/api/v1/actions/{action_id}/reject", headers=h, json={"reason": "benign scanner"})
        assert rejected.status_code == 200 and rejected.json()["status"] == "REJECTED"
        assert (await client.post(f"/api/v1/actions/{action_id}/approve", headers=h)).status_code == 409
        assert networks_of(lab.target)
    finally:
        await env.pool.execute("DELETE FROM security_logs WHERE incident_id = $1", incident_id)
        await env.pool.execute("DELETE FROM incidents WHERE id = $1", incident_id)
