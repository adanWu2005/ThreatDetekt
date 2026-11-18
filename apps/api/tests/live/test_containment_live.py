"""HITL containment against the REAL Docker daemon, real Postgres and real Supabase users (PRD 3.4, 5.1).

Cloudflare / Resend / Slack tests run only when their credentials are present and are skipped with
an explicit reason otherwise; nothing is simulated.
"""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app.containment.audit import verify_chain
from app.containment.cloudflare import CloudflareClient
from app.containment.service import (
    ActionError,
    ContainmentDeps,
    approve_action,
    delete_incident,
    reject_action,
    rollback_action,
)
from tests.live.containment_support import (
    Lab,
    audit_events,
    audit_rows,
    make_incident,
    networks_of,
    propose,
    real_public_ip,
)
from tests.live.supabase_users import TestUser
from tests.live.support import LiveEnv, feodo_c2_records

pytestmark = pytest.mark.live
ISOLATE = "ISOLATE_DOCKER_CONTAINER"
BLOCK = "BLOCK_IP_CLOUDFLARE_WAF"


async def _cleanup(env: LiveEnv, deps: ContainmentDeps, user: TestUser, incident_id: uuid.UUID) -> None:
    # only reversible action types can be rolled back (a delivered SOC escalation cannot be un-sent)
    for row in await env.pool.fetch(
        "SELECT id FROM response_actions WHERE incident_id = $1 AND status = 'APPROVED_EXECUTED' "
        "AND action_type = ANY($2::text[])", incident_id, [ISOLATE, BLOCK]):
        await rollback_action(deps, row["id"], user.soc)
    # logs first: deleting the incident would orphan them (FK is ON DELETE SET NULL)
    await env.pool.execute("DELETE FROM security_logs WHERE incident_id = $1", incident_id)
    await delete_incident(deps, incident_id, user.soc)


async def test_isolate_then_rollback_a_real_container_with_full_audit_trail(
    env: LiveEnv, deps: ContainmentDeps, lab: Lab, responder: TestUser
) -> None:
    ip = await real_public_ip()
    incident_id = await make_incident(env, ip=ip, host=lab.target.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.target.name)
    before = networks_of(lab.target)
    assert lab.network.name in before

    try:
        row = await approve_action(deps, action_id, responder.soc, session_ip=None)
        assert row["status"] == "APPROVED_EXECUTED" and row["approved_by"] == responder.soc.user_id
        assert row["external_reference_id"] == f"docker:{lab.target.id}" and row["executed_at"]
        assert networks_of(lab.target) == set()                       # really cut off from every network
        assert networks_of(lab.unlabeled) == before                    # neighbours untouched
        assert await env.pool.fetchval("SELECT status::text FROM incidents WHERE id = $1", incident_id) == "CONTAINED"

        undone = await rollback_action(deps, action_id, responder.soc)
        assert undone["status"] == "ROLLED_BACK" and undone["rolled_back_by"] == responder.soc.user_id
        assert networks_of(lab.target) == before                       # reconnected to the original network
        assert await env.pool.fetchval("SELECT status::text FROM incidents WHERE id = $1", incident_id) == "INVESTIGATING"

        assert await audit_events(env.pool, action_id) == ["PROPOSED", "APPROVED", "EXECUTED", "ROLLED_BACK"]
        rows = await audit_rows(env.pool, action_id)
        assert verify_chain(rows)
        assert rows[0]["actor_user_id"] is None and rows[0]["detail"]["proposed_by"] == "ai_agent"
        assert {r["actor_email"] for r in rows[1:]} == {responder.soc.email}
        assert rows[2]["detail"]["external_reference_id"] == f"docker:{lab.target.id}"
    finally:
        await _cleanup(env, deps, responder, incident_id)


async def test_container_without_the_opt_in_label_is_never_isolated(
    env: LiveEnv, deps: ContainmentDeps, lab: Lab, responder: TestUser
) -> None:
    incident_id = await make_incident(env, ip=await real_public_ip(), host=lab.unlabeled.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.unlabeled.name)
    before = networks_of(lab.unlabeled)
    try:
        row = await approve_action(deps, action_id, responder.soc, session_ip=None)
        assert row["status"] == "FAILED" and "not opted in" in row["failure_reason"]
        assert networks_of(lab.unlabeled) == before
        assert await audit_events(env.pool, action_id) == ["PROPOSED", "APPROVED", "EXECUTION_FAILED"]
        assert verify_chain(await audit_rows(env.pool, action_id))
    finally:
        await _cleanup(env, deps, responder, incident_id)


@pytest.mark.parametrize(
    ("label", "ip"),
    [("public DNS", "1.1.1.1"), ("public DNS", "8.8.8.8"), ("loopback", "127.0.0.1"),
     ("RFC1918", "10.1.2.3"), ("RFC1918", "192.168.0.10"), ("link-local metadata", "169.254.169.254")],
)
async def test_protected_addresses_are_refused_at_execution_time_before_any_network_call(
    env: LiveEnv, deps: ContainmentDeps, responder: TestUser, label: str, ip: str
) -> None:
    """A tampered row (bypassing proposal-time screening) must still be stopped by the executor.
    Cloudflare is never reached: FAILED with a refusal, not a 503 'not configured'."""
    incident_id = await make_incident(env, ip=ip, host="soc-honeypot")
    row = await env.pool.fetchrow(
        "INSERT INTO response_actions (incident_id, action_type, action_parameters, rationale, status) "
        "VALUES ($1, $2, $3, 'tampered row', 'PENDING_APPROVAL') RETURNING id",
        incident_id, BLOCK, {"ip": ip, "mode": "block"})
    assert row is not None
    try:
        out = await approve_action(deps, row["id"], responder.soc, session_ip=None)
        assert out["status"] == "FAILED", label
        assert out["failure_reason"].startswith("refused at execution time"), out["failure_reason"]
        assert out["external_reference_id"] is None
    finally:
        await _cleanup(env, deps, responder, incident_id)


async def test_operators_own_session_ip_is_protected(
    env: LiveEnv, deps: ContainmentDeps, responder: TestUser
) -> None:
    ip = await real_public_ip()
    incident_id = await make_incident(env, ip=ip, host="soc-honeypot")
    action_id = await propose(env.pool, incident_id, BLOCK, ip)
    try:
        out = await approve_action(deps, action_id, responder.soc, session_ip=ip)
        assert out["status"] == "FAILED" and "session IP" in out["failure_reason"]
    finally:
        await _cleanup(env, deps, responder, incident_id)


async def test_ip_that_is_not_in_the_incident_is_refused(
    env: LiveEnv, deps: ContainmentDeps, responder: TestUser
) -> None:
    in_incident, stranger = await real_public_ip(21), await real_public_ip(22)
    incident_id = await make_incident(env, ip=in_incident, host="soc-honeypot")
    row = await env.pool.fetchrow(
        "INSERT INTO response_actions (incident_id, action_type, action_parameters, rationale) "
        "VALUES ($1, $2, $3, 'tampered row') RETURNING id", incident_id, BLOCK, {"ip": stranger, "mode": "block"})
    assert row is not None
    try:
        out = await approve_action(deps, row["id"], responder.soc, session_ip=None)
        assert out["status"] == "FAILED" and "not part of this incident" in out["failure_reason"]
    finally:
        await _cleanup(env, deps, responder, incident_id)


async def test_concurrent_approvals_execute_exactly_once(
    env: LiveEnv, deps: ContainmentDeps, lab: Lab, responder: TestUser
) -> None:
    incident_id = await make_incident(env, ip=await real_public_ip(), host=lab.target.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.target.name)
    try:
        results = await asyncio.gather(
            *(approve_action(deps, action_id, responder.soc, None) for _ in range(4)), return_exceptions=True)
        ok = [r for r in results if isinstance(r, dict)]
        refused = [r for r in results if isinstance(r, ActionError)]
        assert len(ok) == 1 and ok[0]["status"] == "APPROVED_EXECUTED"
        assert len(refused) == 3 and {r.status_code for r in refused} == {409}
        assert (await audit_events(env.pool, action_id)).count("EXECUTED") == 1
    finally:
        await _cleanup(env, deps, responder, incident_id)


async def test_state_machine_reject_then_nothing_else_is_allowed(
    env: LiveEnv, deps: ContainmentDeps, lab: Lab, responder: TestUser
) -> None:
    incident_id = await make_incident(env, ip=await real_public_ip(), host=lab.target.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.target.name)
    try:
        with pytest.raises(ActionError) as not_executed:
            await rollback_action(deps, action_id, responder.soc)      # nothing to undo yet
        assert not_executed.value.status_code == 409
        rejected = await reject_action(deps, action_id, responder.soc, "analyst disagrees")
        assert rejected["status"] == "REJECTED" and rejected["rejected_by"] == responder.soc.user_id
        for op in (approve_action(deps, action_id, responder.soc, None), reject_action(deps, action_id, responder.soc, None)):
            with pytest.raises(ActionError) as exc:
                await op
            assert exc.value.status_code == 409
        assert networks_of(lab.target)  # never touched
        assert await audit_events(env.pool, action_id) == ["PROPOSED", "REJECTED"]
        with pytest.raises(ActionError) as missing:
            await approve_action(deps, uuid.uuid4(), responder.soc, None)
        assert missing.value.status_code == 404
    finally:
        await _cleanup(env, deps, responder, incident_id)


async def test_incident_with_active_containment_cannot_be_deleted(
    env: LiveEnv, deps: ContainmentDeps, lab: Lab, admin: TestUser
) -> None:
    incident_id = await make_incident(env, ip=await real_public_ip(), host=lab.target.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.target.name)
    await approve_action(deps, action_id, admin.soc, None)
    with pytest.raises(ActionError) as exc:
        await delete_incident(deps, incident_id, admin.soc)
    assert exc.value.status_code == 409                       # the undo handle would be destroyed
    await rollback_action(deps, action_id, admin.soc)
    await env.pool.execute("DELETE FROM security_logs WHERE incident_id = $1", incident_id)
    await delete_incident(deps, incident_id, admin.soc)
    assert await env.pool.fetchval("SELECT count(*) FROM incidents WHERE id = $1", incident_id) == 0
    assert await audit_events(env.pool, action_id) == [   # the audit trail outlives the incident
        "PROPOSED", "APPROVED", "EXECUTED", "ROLLED_BACK", "INCIDENT_DELETED"]
    assert verify_chain(await audit_rows(env.pool, action_id))


async def test_audit_rows_are_append_only(env: LiveEnv, deps: ContainmentDeps, lab: Lab, responder: TestUser) -> None:
    import asyncpg

    incident_id = await make_incident(env, ip=await real_public_ip(), host=lab.target.name)
    action_id = await propose(env.pool, incident_id, ISOLATE, lab.target.name)
    try:
        with pytest.raises(asyncpg.RaiseError, match="append-only"):
            await env.pool.execute("UPDATE response_action_audit SET event = 'EDITED' WHERE action_id = $1", action_id)
        with pytest.raises(asyncpg.RaiseError, match="append-only"):
            await env.pool.execute("DELETE FROM response_action_audit WHERE action_id = $1", action_id)
    finally:
        await _cleanup(env, deps, responder, incident_id)


# ------------------------------------------------------------------ credential-dependent paths


async def test_block_without_cloudflare_credentials_stays_pending(
    env: LiveEnv, deps: ContainmentDeps, responder: TestUser
) -> None:
    if env.settings.has("cloudflare_api_token") and env.settings.has("cloudflare_zone_id"):
        pytest.skip("Cloudflare is configured; see test_cloudflare_block_and_rollback_live")
    rec = (await feodo_c2_records(1))[0]
    incident_id = await make_incident(env, ip=rec["ip_address"], host="soc-honeypot")
    action_id = await propose(env.pool, incident_id, BLOCK, rec["ip_address"])
    try:
        with pytest.raises(ActionError) as exc:
            await approve_action(deps, action_id, responder.soc, None)
        assert exc.value.status_code == 503 and "CLOUDFLARE_API_TOKEN" in exc.value.message
        # a missing credential is not a failed action: it stays approvable once configured
        assert await env.pool.fetchval(
            "SELECT status::text FROM response_actions WHERE id = $1", action_id) == "PENDING_APPROVAL"
        assert "APPROVED" not in await audit_events(env.pool, action_id)
    finally:
        await _cleanup(env, deps, responder, incident_id)


async def test_cloudflare_block_and_rollback_live(
    env: LiveEnv, deps: ContainmentDeps, responder: TestUser
) -> None:
    if not (env.settings.has("cloudflare_api_token") and env.settings.has("cloudflare_zone_id")):
        pytest.skip("CLOUDFLARE_API_TOKEN / CLOUDFLARE_ZONE_ID not set")
    cf = CloudflareClient(env.http, env.settings)
    assert await cf.verify_token()
    rec = (await feodo_c2_records(1))[0]            # a real, currently listed botnet C2: safe to block
    ip = rec["ip_address"]
    incident_id = await make_incident(env, ip=ip, host="soc-honeypot")
    action_id = await propose(env.pool, incident_id, BLOCK, ip)
    try:
        row = await approve_action(deps, action_id, responder.soc, None)
        assert row["status"] == "APPROVED_EXECUTED", row["failure_reason"]
        rule_id = row["external_reference_id"]
        live = await cf.get_rule(rule_id)
        assert live is not None and live["configuration"]["value"] == ip and live["mode"] == "block"
        await rollback_action(deps, action_id, responder.soc)
        assert await cf.get_rule(rule_id) is None   # really removed from Cloudflare
        assert await audit_events(env.pool, action_id) == ["PROPOSED", "APPROVED", "EXECUTED", "ROLLED_BACK"]
    finally:
        await _cleanup(env, deps, responder, incident_id)


async def test_soc_escalation_dispatch(env: LiveEnv, deps: ContainmentDeps, responder: TestUser) -> None:
    email = env.settings.has("resend_api_key") and env.settings.has("alert_email_to")
    chat = env.settings.has("slack_webhook_url")
    incident_id = await make_incident(env, ip=await real_public_ip(), host="soc-honeypot")
    action_id = await propose(env.pool, incident_id, "DISPATCH_SOC_ESCALATION", "soc", risk="LOW")
    try:
        row = await approve_action(deps, action_id, responder.soc, None)
        if email or chat:
            assert row["status"] == "APPROVED_EXECUTED", row["failure_reason"]
            assert row["external_reference_id"]
        else:  # nothing configured: the action fails loudly instead of pretending to send
            assert row["status"] == "FAILED"
            assert "not configured" in row["failure_reason"]
    finally:
        await _cleanup(env, deps, responder, incident_id)
