"""Open an incident from a real threat-intel feed record (PRD 3.5 "Live Attack Trigger Bar").

Feed records are context by design (ingestion does not open incidents for them on its own). An analyst
can promote one: the newest unlinked live record of a feed becomes the incident's evidence. Nothing is
invented: the indicator, its type and its metadata all come from the stored feed row, and indicators
that fail validation (non-public IP, malformed domain/hash) are skipped.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from typing import Any, Literal

import asyncpg

from app.ingest.models import FEED_SOURCES, LOCAL_SOURCES
from app.security.validators import is_public_unicast, validate_domain, validate_sha256

FeedChoice = Literal["threatfox", "urlhaus", "dshield", "feodo"]
SOURCE_OF: dict[str, str] = {
    "threatfox": "threatfox_live", "urlhaus": "urlhaus_live", "dshield": "dshield_live", "feodo": "feodo_live",
}
LABEL: dict[str, str] = {
    "threatfox_live": "ThreatFox", "urlhaus_live": "URLhaus", "dshield_live": "DShield", "feodo_live": "Feodo Tracker",
}
# DShield: the most-reported attack sources first. Other feeds: newest first.
_ORDER: dict[str, str] = {
    "dshield_live": "COALESCE((raw_payload->>'reports')::bigint, 0) DESC, observed_at DESC",
    "threatfox_live": "observed_at DESC",
    "urlhaus_live": "observed_at DESC",
    "feodo_live": "observed_at DESC",
}
_CANDIDATES = 60


class NoFeedRecord(Exception):
    """No suitable unlinked live record is stored (the telemetry ingestor may not be running)."""


@dataclass(frozen=True)
class Indicator:
    value: str
    ioc_type: str  # ip | sha256 | domain


def pick_indicator(row: dict[str, Any]) -> Indicator | None:
    """The strongest valid indicator of a stored feed row, or None. Pure validation, no network."""
    ip = row.get("ip")
    if ip:
        try:
            if is_public_unicast(ipaddress.ip_address(str(ip))):
                return Indicator(str(ip), "ip")
        except ValueError:
            pass
    sha = row.get("file_hash_sha256")
    if sha:
        try:
            return Indicator(validate_sha256(str(sha)).lower(), "sha256")
        except ValueError:
            pass
    payload = row.get("raw_payload") or {}
    for candidate in (payload.get("ioc") if payload.get("ioc_type") == "domain" else None, payload.get("host")):
        if candidate:
            try:
                return Indicator(validate_domain(str(candidate)), "domain")
            except ValueError:
                continue
    return None


def severity_for(source_type: str, payload: dict[str, Any]) -> str:
    if source_type == "feodo_live" or payload.get("threat_type") == "botnet_cc":
        return "CRITICAL"
    if source_type == "threatfox_live":
        return "HIGH" if int(payload.get("confidence_level") or 0) >= 75 else "MEDIUM"
    if source_type == "urlhaus_live":
        return "HIGH" if payload.get("url_status") == "online" else "MEDIUM"
    return "MEDIUM"  # dshield: a reported scanner, not proof of compromise


async def open_incident_from_feed(pool: asyncpg.Pool[asyncpg.Record], choice: FeedChoice) -> dict[str, Any]:
    source_type = SOURCE_OF[choice]
    assert source_type in FEED_SOURCES
    async with pool.acquire() as conn, conn.transaction():
        rows = await conn.fetch(
            "SELECT id, host(source_ip) AS ip, file_hash_sha256, raw_payload, observed_at "  # noqa: S608 - _ORDER is a fixed constant
            "FROM security_logs WHERE source_type = $1 AND incident_id IS NULL "
            "AND (source_ip IS NOT NULL OR file_hash_sha256 IS NOT NULL OR raw_payload ? 'host' "
            "     OR raw_payload->>'ioc_type' = 'domain') "
            f"ORDER BY {_ORDER[source_type]} LIMIT $2 FOR UPDATE SKIP LOCKED",
            source_type, _CANDIDATES)
        candidates = [(r, ind) for r in rows if (ind := pick_indicator(dict(r))) is not None]
        # A feed re-lists the same indicator on every poll, so several unlinked rows can carry it. Never
        # open a second case for an indicator that already has an active one.
        active: set[str] = {
            rec["primary_ioc"] for rec in await conn.fetch(
                "SELECT primary_ioc FROM incidents WHERE primary_ioc = ANY($1::text[]) "
                "AND status NOT IN ('CLOSED', 'FALSE_POSITIVE')", [ind.value for _, ind in candidates])}
        chosen = next(((r, ind) for r, ind in candidates if ind.value not in active), None)
        if chosen is None:
            raise NoFeedRecord(
                f"No new {LABEL[source_type]} indicators are available to investigate right now. "
                "Threat feeds refresh every minute; please try again shortly.")
        row, ind = chosen
        payload: dict[str, Any] = row["raw_payload"]
        severity = severity_for(source_type, payload)
        title = f"{LABEL[source_type]}-listed {ind.ioc_type} {ind.value}"[:200]
        incident_id: uuid.UUID = await conn.fetchval(
            "INSERT INTO incidents (title, severity, primary_ioc, ioc_type, target_asset) "
            "VALUES ($1, $2::incident_severity, $3, $4, $5) RETURNING id",
            title, severity, ind.value, ind.ioc_type, "threat-intel-feed")
        await conn.execute("UPDATE security_logs SET incident_id = $2 WHERE id = $1", row["id"], incident_id)
        pulled = 0
        if ind.ioc_type == "ip":
            # Real local activity from the same address in the last 24 h becomes part of the case.
            tag = await conn.execute(
                "UPDATE security_logs SET incident_id = $1 WHERE incident_id IS NULL "
                "AND source_type = ANY($2::text[]) AND source_ip = $3::inet "
                "AND observed_at >= now() - interval '24 hours'",
                incident_id, sorted(LOCAL_SOURCES), ind.value)
            pulled = int(tag.rsplit(" ", 1)[-1])
    return {"incident_id": str(incident_id), "source": choice, "indicator": ind.value,
            "indicator_type": ind.ioc_type, "severity": severity, "title": title,
            "feed_record_observed_at": row["observed_at"], "local_events_linked": pulled}
