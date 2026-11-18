"""Ingestion pipeline: dedupe -> detect -> enrich (threat-intel + velocity) -> triage -> correlate -> store.

Correlation (PRD 3.2): events sharing an attacker IP or actor username inside a sliding window
(default 30 min, measured from the newest event already in the incident) join one incident. Events
that have neither fall back to the target host. A shared target host alone does NOT merge events from
different attackers: on a single-host honeypot that would collapse every attack into one incident.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import anthropic
import asyncpg

from app.config import Settings
from app.ingest.detection import (
    SEVERITY_RANK,
    Detection,
    detect,
    max_severity,
)
from app.ingest.models import FEED_SOURCES, LOCAL_SOURCES, EventResult, IngestEvent, IngestResponse
from app.ingest.triage import triage_event
from app.osint.infra import RedisClient

LOCAL_LIST = sorted(LOCAL_SOURCES)
FEED_LIST = sorted(FEED_SOURCES - {"cisa_kev_live"})  # KEV carries CVEs, not attacker IPs


@dataclass
class IngestDeps:
    settings: Settings
    pool: asyncpg.Pool[asyncpg.Record]
    redis: RedisClient
    llm: anthropic.AsyncAnthropic | None
    on_incident_created: Callable[[uuid.UUID, str], None] | None = None


# --------------------------------------------------------------------------- enrichment


async def _threat_intel_matches(
    pool: asyncpg.Pool[asyncpg.Record], event: IngestEvent, d: Detection
) -> None:
    """Local activity from an address/hash that live feeds currently list as malicious."""
    if event.source_ip is not None:
        rows = await pool.fetch(
            "SELECT DISTINCT source_type, raw_payload->>'malware' AS malware, "
            "raw_payload->>'threat_type' AS threat_type FROM security_logs "
            "WHERE source_type = ANY($1::text[]) AND source_ip = $2::inet "
            "AND observed_at >= now() - interval '7 days' LIMIT 10",
            FEED_LIST, event.source_ip,
        )
        if rows:
            feeds = [{"feed": r["source_type"], "malware": r["malware"], "threat_type": r["threat_type"]}
                     for r in rows]
            critical = any(f["feed"] == "feodo_live" or f["threat_type"] == "botnet_cc" for f in feeds)
            d.add("threat_intel_ip_match", "known_malicious_infrastructure",
                  "CRITICAL" if critical else "HIGH")
            d.intel["ip_feeds"] = feeds
    if event.file_hash_sha256 is not None:
        rows = await pool.fetch(
            "SELECT DISTINCT source_type, raw_payload->>'malware' AS malware FROM security_logs "
            "WHERE source_type = ANY($1::text[]) AND file_hash_sha256 = $2 LIMIT 10",
            FEED_LIST, event.file_hash_sha256,
        )
        if rows:
            d.add("threat_intel_hash_match", "known_malware", "CRITICAL")
            d.intel["hash_feeds"] = [{"feed": r["source_type"], "malware": r["malware"]} for r in rows]


async def _velocity(
    pool: asyncpg.Pool[asyncpg.Record], settings: Settings, event: IngestEvent, d: Detection
) -> None:
    if event.source_ip is None:
        return
    window = settings.correlation_window_minutes
    if event.source_type == "auth_log":
        prior = int(await pool.fetchval(
            "SELECT count(*) FROM security_logs WHERE source_type = 'auth_log' AND source_ip = $1::inet "
            "AND detection->'rules' ? 'auth_failed_login' "
            "AND observed_at BETWEEN $2::timestamptz - make_interval(mins => $3::int) AND $2::timestamptz",
            event.source_ip, event.observed_at, window,
        ))
        kind = event.raw_payload.get("auth_event")
        if kind == "accepted" and prior >= settings.ssh_bruteforce_threshold:
            d.add("auth_login_after_bruteforce", "account_compromise", "CRITICAL")
        elif "auth_failed_login" in d.rules and prior + 1 >= settings.ssh_bruteforce_threshold:
            d.add("auth_bruteforce_velocity", "brute_force", "HIGH")
    elif event.source_type == "nginx_honeypot":
        prior = int(await pool.fetchval(
            "SELECT count(*) FROM security_logs WHERE source_type = 'nginx_honeypot' "
            "AND source_ip = $1::inet AND observed_at BETWEEN $2::timestamptz - make_interval(mins => $3::int) AND $2::timestamptz",
            event.source_ip, event.observed_at, window,
        ))
        if prior + 1 >= settings.web_scan_threshold:
            d.add("web_request_velocity", "reconnaissance", "MEDIUM")


async def _feed_matches_local_activity(
    pool: asyncpg.Pool[asyncpg.Record], event: IngestEvent, d: Detection
) -> None:
    """A feed just listed an address that has already touched our assets."""
    if event.source_ip is None or event.source_type not in FEED_LIST:
        return
    n = int(await pool.fetchval(
        "SELECT count(*) FROM security_logs WHERE source_type = ANY($1::text[]) "
        "AND source_ip = $2::inet AND observed_at >= now() - interval '24 hours'",
        LOCAL_LIST, event.source_ip,
    ))
    if n:
        critical = event.source_type == "feodo_live" or event.raw_payload.get("threat_type") == "botnet_cc"
        d.add("threat_intel_ip_match", "known_malicious_infrastructure", "CRITICAL" if critical else "HIGH")
        d.intel["local_events_from_listed_ip"] = n
        d.intel["ip_feeds"] = [{"feed": event.source_type, "malware": event.raw_payload.get("malware"),
                                "threat_type": event.raw_payload.get("threat_type")}]


# --------------------------------------------------------------------------- correlation / storage


def _lock_key(event: IngestEvent) -> str:
    if event.source_ip:
        return f"ip:{event.source_ip}"
    if event.actor_user:
        return f"user:{event.actor_user}"
    return f"host:{event.target_host or 'unknown'}"


async def _find_open_incident(
    conn: asyncpg.pool.PoolConnectionProxy[asyncpg.Record], event: IngestEvent, window_minutes: int
) -> tuple[uuid.UUID, str] | None:
    if event.source_ip is None and event.actor_user is None:
        match_sql = "l.target_host = $3::text AND l.source_ip IS NULL AND l.actor_user IS NULL"
        params: list[Any] = [event.observed_at, window_minutes, event.target_host or "unknown"]
    else:
        match_sql = "(($3::inet IS NOT NULL AND l.source_ip = $3::inet) OR ($4::text IS NOT NULL AND l.actor_user = $4::text))"
        params = [event.observed_at, window_minutes, event.source_ip, event.actor_user]
    row = await conn.fetchrow(
        "SELECT i.id, i.severity::text AS severity FROM incidents i "  # noqa: S608 - fixed fragments
        "WHERE i.status NOT IN ('CLOSED', 'FALSE_POSITIVE') AND EXISTS ("
        "  SELECT 1 FROM security_logs l WHERE l.incident_id = i.id "
        "  AND l.observed_at BETWEEN $1::timestamptz - make_interval(mins => $2::int) AND $1::timestamptz + make_interval(mins => $2::int) "
        f"  AND {match_sql}) ORDER BY i.created_at DESC LIMIT 1",
        *params,
    )
    return (row["id"], row["severity"]) if row else None


def _incident_title(event: IngestEvent, d: Detection) -> str:
    where = f"from {event.source_ip}" if event.source_ip else f"on {event.target_host or 'unknown host'}"
    return f"{d.summary.capitalize()} {where}"[:200]


async def _store_event(
    pool: asyncpg.Pool[asyncpg.Record], settings: Settings, event: IngestEvent, fp: str, d: Detection
) -> tuple[bool, uuid.UUID | None, str | None, bool]:
    """Returns (stored, incident_id, incident_severity, incident_created)."""
    async with pool.acquire() as conn, conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", _lock_key(event))
        log_id = await conn.fetchval(
            "INSERT INTO security_logs (source_type, source_ip, target_host, http_method, request_uri, "
            "file_hash_sha256, cve_id, raw_payload, observed_at, actor_user, fingerprint, detection) "
            "VALUES ($1, $2::inet, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) "
            "ON CONFLICT DO NOTHING RETURNING id",
            event.source_type, event.source_ip, event.target_host, event.http_method,
            event.request_uri, event.file_hash_sha256, event.cve_id,
            {**event.raw_payload, **({"user_agent": event.user_agent} if event.user_agent else {})},
            event.observed_at, event.actor_user, fp, d.as_json(),
        )
        if log_id is None:
            return False, None, None, False

        incident_id: uuid.UUID | None = None
        severity: str | None = None
        created = False
        is_local = event.source_type in LOCAL_SOURCES
        existing = await _find_open_incident(conn, event, settings.correlation_window_minutes) if (
            is_local or d.incident_worthy) else None
        if existing is not None:
            incident_id, current = existing
            severity = max_severity(current, d.severity) if d.incident_worthy else current
            if severity != current:
                await conn.execute(
                    "UPDATE incidents SET severity = $2::incident_severity WHERE id = $1",
                    incident_id, severity)
        elif d.incident_worthy:
            ioc, ioc_type = (event.source_ip, "ip") if event.source_ip else (
                event.target_host or "unknown", "host")
            incident_id = await conn.fetchval(
                "INSERT INTO incidents (title, severity, primary_ioc, ioc_type, target_asset) "
                "VALUES ($1, $2::incident_severity, $3, $4, $5) RETURNING id",
                _incident_title(event, d), d.severity, ioc, ioc_type, event.target_host or "unknown",
            )
            severity, created = d.severity, True
            if event.source_ip:
                # Pull earlier, below-threshold activity from the same address into the new incident
                # (e.g. the first failed logins before the brute-force velocity rule fired, or local
                # traffic from an address a feed has only just listed).
                is_feed = event.source_type in FEED_SOURCES
                await conn.execute(
                    "UPDATE security_logs SET incident_id = $1 WHERE incident_id IS NULL "
                    "AND source_type = ANY($2::text[]) AND source_ip = $3::inet "
                    "AND observed_at >= $4::timestamptz - make_interval(mins => $5::int) AND observed_at <= $4::timestamptz",
                    incident_id, LOCAL_LIST, event.source_ip,
                    datetime.now(UTC) if is_feed else event.observed_at,
                    24 * 60 if is_feed else settings.correlation_window_minutes)
        if incident_id is not None:
            await conn.execute("UPDATE security_logs SET incident_id = $2 WHERE id = $1", log_id, incident_id)
        return True, incident_id, severity, created


# --------------------------------------------------------------------------- bulk feed storage


async def _addresses_with_local_activity(
    pool: asyncpg.Pool[asyncpg.Record], feed_events: list[IngestEvent]
) -> set[str]:
    ips = sorted({e.source_ip for e in feed_events if e.source_ip})
    if not ips:
        return set()
    rows = await pool.fetch(
        "SELECT DISTINCT host(source_ip) AS ip FROM security_logs WHERE source_type = ANY($1::text[]) "
        "AND source_ip = ANY($2::inet[]) AND observed_at >= now() - interval '24 hours'",
        LOCAL_LIST, ips)
    return {r["ip"] for r in rows}


async def _bulk_store_feed_events(
    pool: asyncpg.Pool[asyncpg.Record], items: list[tuple[IngestEvent, str]]
) -> None:
    rows = []
    for e, fp in items:
        d = detect(e)
        rows.append((e.source_type, e.source_ip, e.target_host, e.http_method, e.request_uri,
                     e.file_hash_sha256, e.cve_id, e.raw_payload, e.observed_at, e.actor_user, fp,
                     d.as_json()))
    await pool.executemany(
        "INSERT INTO security_logs (source_type, source_ip, target_host, http_method, request_uri, "
        "file_hash_sha256, cve_id, raw_payload, observed_at, actor_user, fingerprint, detection) "
        "VALUES ($1, $2::inet, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) ON CONFLICT DO NOTHING", rows)


# --------------------------------------------------------------------------- orchestration


async def ingest_events(deps: IngestDeps, events: list[IngestEvent]) -> IngestResponse:
    s, pool = deps.settings, deps.pool
    ordered = sorted(events, key=lambda e: e.observed_at)
    fingerprints = [e.fingerprint() for e in ordered]
    known = {r["fingerprint"] for r in await pool.fetch(
        "SELECT fingerprint FROM security_logs WHERE fingerprint = ANY($1::text[])", fingerprints)}

    results: list[EventResult] = []
    stored = duplicates = created_n = updated_n = 0
    triage_counts: dict[str, int] = {}
    created_ids: list[tuple[uuid.UUID, str]] = []

    # Feed records that do not touch anything we have seen are stored in one bulk statement; only
    # those whose address already hit our assets need the per-event incident path.
    fresh = [(e, fp) for e, fp in zip(ordered, fingerprints, strict=True) if fp not in known]
    feed_pairs = [(e, fp) for e, fp in fresh if e.source_type in FEED_SOURCES]
    listed_with_local = await _addresses_with_local_activity(pool, [e for e, _ in feed_pairs])
    bulk: list[tuple[IngestEvent, str]] = [
        (e, fp) for e, fp in feed_pairs if e.source_ip is None or e.source_ip not in listed_with_local]
    bulk_fps = {fp for _, fp in bulk}
    if bulk:
        await _bulk_store_feed_events(pool, bulk)
        for e, fp in bulk:
            known.add(fp)
            stored += 1
            results.append(EventResult(fingerprint=fp, outcome="stored", rules=detect(e).rules))

    for event, fp in zip(ordered, fingerprints, strict=True):
        if fp in bulk_fps:
            continue
        if fp in known:
            duplicates += 1
            results.append(EventResult(fingerprint=fp, outcome="duplicate"))
            continue
        known.add(fp)

        d = detect(event)
        if event.source_type in LOCAL_SOURCES:
            await _threat_intel_matches(pool, event, d)
            await _velocity(pool, s, event, d)
            if not d.rules:
                verdict, status = await triage_event(s, deps.redis, deps.llm, event)
                triage_counts[status] = triage_counts.get(status, 0) + 1
                d.triage = {"status": status, **({"verdict": verdict} if verdict else {})}
                if verdict and verdict["malicious"] and verdict["category"] != "benign":
                    d.add(f"llm_triage_{verdict['category']}", str(verdict["category"]),
                          str(verdict["severity"]))
        else:
            await _feed_matches_local_activity(pool, event, d)
        d.finalize(event)

        ok, incident_id, severity, created = await _store_event(pool, s, event, fp, d)
        if not ok:
            duplicates += 1
            results.append(EventResult(fingerprint=fp, outcome="duplicate"))
            continue
        stored += 1
        if incident_id is not None:
            if created:
                created_n += 1
                created_ids.append((incident_id, d.severity))
            else:
                updated_n += 1
        results.append(EventResult(
            fingerprint=fp, outcome="stored", incident_id=str(incident_id) if incident_id else None,
            severity=severity or (d.severity if d.rules else None), rules=d.rules))

    if deps.on_incident_created is not None:
        for incident_id, severity in created_ids:
            deps.on_incident_created(incident_id, severity)

    return IngestResponse(
        received=len(events), stored=stored, duplicates=duplicates, incidents_created=created_n,
        incidents_updated=updated_n, triage=triage_counts, results=results)


def severity_at_least(severity: str, minimum: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(minimum.upper(), SEVERITY_RANK["HIGH"])
