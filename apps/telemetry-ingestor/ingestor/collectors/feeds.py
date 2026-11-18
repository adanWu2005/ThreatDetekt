"""Live threat-intelligence feeds (PRD 1): DShield, ThreatFox, URLhaus, Feodo Tracker, CISA KEV.

Each `fetch_*` returns normalized events straight from the real service. Records carry a stable
`event_id` (the feed's own identifier) so polling every 60 seconds never creates duplicates.
Feed records are context for correlation; the API opens an incident only when a listed indicator
actually touches this environment.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx

from ingestor.collectors.base import Event, make_event, parse_abusech_time, public_ip, utcnow

DSHIELD_URL = "https://isc.sans.edu/api/sources/attacks/{limit}/?json"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{limit}/"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SHA256_LEN = 64


class FeedError(RuntimeError):
    pass


async def _get_json(http: httpx.AsyncClient, url: str, *, headers: dict[str, str] | None = None) -> Any:
    try:
        resp = await http.get(url, headers=headers, follow_redirects=True)
    except httpx.HTTPError as exc:
        raise FeedError(f"{urlsplit(url).hostname}: unreachable ({type(exc).__name__})") from None
    if resp.status_code != 200:
        raise FeedError(f"{urlsplit(url).hostname}: HTTP {resp.status_code}")
    return resp.json()


async def fetch_dshield(http: httpx.AsyncClient, limit: int = 100) -> list[Event]:
    """SANS ISC DShield: the most active attacking sources reported by sensors worldwide."""
    records = await _get_json(http, DSHIELD_URL.format(limit=limit))
    now = utcnow()
    events: list[Event] = []
    for rec in records:
        ip = public_ip(rec.get("ip"))
        if ip is None:
            continue
        events.append(make_event(
            "dshield_live", now, event_id=f"{ip}:{rec.get('lastseen')}", source_ip=ip,
            raw_payload={"feed": "dshield", "threat_type": "reported_attack_source",
                         "reports": rec.get("count"), "targets_attacked": rec.get("attacks"),
                         "first_seen": rec.get("firstseen"), "last_seen": rec.get("lastseen")}))
    return events


def _threatfox_event(rec: dict[str, Any]) -> Event | None:
    ioc, ioc_type = str(rec["ioc"]), rec["ioc_type"]
    first_seen = parse_abusech_time(rec["first_seen"])
    payload = {"feed": "threatfox", "ioc": ioc, "ioc_type": ioc_type, "threat_type": rec.get("threat_type"),
               "malware": rec.get("malware_printable"), "confidence_level": rec.get("confidence_level"),
               "tags": rec.get("tags"), "reference": rec.get("reference"), "first_seen": rec["first_seen"]}
    fields: dict[str, Any] = {}
    if ioc_type == "ip:port":
        host, _, port = ioc.rpartition(":")
        fields["source_ip"] = public_ip(host)
        payload["port"] = port
    elif ioc_type == "url":
        fields["request_uri"] = ioc[:4096]
        fields["source_ip"] = public_ip(urlsplit(ioc).hostname)
    elif ioc_type == "sha256_hash" and len(ioc) == SHA256_LEN:
        fields["file_hash_sha256"] = ioc.lower()
    return make_event("threatfox_live", first_seen, event_id=str(rec["id"]), raw_payload=payload, **fields)


async def fetch_threatfox(http: httpx.AsyncClient, auth_key: str, lookback_minutes: int) -> list[Event]:
    """abuse.ch ThreatFox: IoCs (C2 endpoints, payload hashes, malware URLs) from the last day,
    filtered to those first seen within the lookback window."""
    try:
        resp = await http.post(THREATFOX_URL, headers={"Auth-Key": auth_key},
                               json={"query": "get_iocs", "days": 1}, timeout=60)
    except httpx.HTTPError as exc:
        raise FeedError(f"threatfox: unreachable ({type(exc).__name__})") from None
    if resp.status_code in (401, 403):
        raise FeedError("threatfox: ABUSECH_AUTH_KEY rejected by abuse.ch")
    if resp.status_code != 200:
        raise FeedError(f"threatfox: HTTP {resp.status_code}")
    body = resp.json()
    if body.get("query_status") != "ok":
        raise FeedError(f"threatfox: query_status={body.get('query_status')}")
    cutoff = utcnow() - timedelta(minutes=lookback_minutes)
    events: list[Event] = []
    for rec in body.get("data") or []:
        if parse_abusech_time(rec["first_seen"]) < cutoff:
            continue
        event = _threatfox_event(rec)
        if event is not None:
            events.append(event)
    return events


async def fetch_urlhaus(http: httpx.AsyncClient, auth_key: str, lookback_minutes: int,
                        limit: int = 100) -> list[Event]:
    """abuse.ch URLhaus: recently submitted malware-distribution URLs."""
    body = await _get_json(http, URLHAUS_URL.format(limit=limit), headers={"Auth-Key": auth_key})
    if body.get("query_status") != "ok":
        raise FeedError(f"urlhaus: query_status={body.get('query_status')}")
    cutoff = utcnow() - timedelta(minutes=lookback_minutes)
    events: list[Event] = []
    for rec in body.get("urls") or []:
        added = parse_abusech_time(rec["date_added"])
        if added < cutoff:
            continue
        events.append(make_event(
            "urlhaus_live", added, event_id=str(rec["id"]), source_ip=public_ip(rec.get("host")),
            request_uri=str(rec["url"])[:4096],
            raw_payload={"feed": "urlhaus", "url": rec["url"], "host": rec.get("host"),
                         "url_status": rec.get("url_status"), "threat_type": rec.get("threat"),
                         "tags": rec.get("tags"), "reference": rec.get("urlhaus_reference")}))
    return events


async def fetch_feodo(http: httpx.AsyncClient) -> list[Event]:
    """abuse.ch Feodo Tracker: botnet C2 servers (Emotet, QakBot, Dridex...)."""
    records = await _get_json(http, FEODO_URL)
    now = utcnow()
    events: list[Event] = []
    for rec in records:
        ip = public_ip(rec.get("ip_address"))
        if ip is None:
            continue
        events.append(make_event(
            "feodo_live", now, event_id=f"{ip}:{rec.get('port')}:{rec.get('last_online')}", source_ip=ip,
            raw_payload={"feed": "feodo", "threat_type": "botnet_cc", "port": rec.get("port"),
                         "status": rec.get("status"), "malware": rec.get("malware"),
                         "as_name": rec.get("as_name"), "country": rec.get("country"),
                         "first_seen": rec.get("first_seen"), "last_online": rec.get("last_online")}))
    return events


async def fetch_kev(http: httpx.AsyncClient, lookback_days: int) -> list[Event]:
    """CISA Known Exploited Vulnerabilities added within the lookback window."""
    catalog = await _get_json(http, KEV_URL)
    cutoff = (utcnow() - timedelta(days=lookback_days)).date()
    events: list[Event] = []
    for vuln in catalog.get("vulnerabilities", []):
        added = datetime.strptime(vuln["dateAdded"], "%Y-%m-%d").replace(tzinfo=UTC)
        if added.date() < cutoff:
            continue
        events.append(make_event(
            "cisa_kev_live", added, event_id=vuln["cveID"], cve_id=vuln["cveID"],
            raw_payload={"feed": "cisa_kev", "vendor": vuln.get("vendorProject"), "product": vuln.get("product"),
                         "name": vuln.get("vulnerabilityName"), "description": vuln.get("shortDescription"),
                         "required_action": vuln.get("requiredAction"), "due_date": vuln.get("dueDate"),
                         "ransomware_use": vuln.get("knownRansomwareCampaignUse"),
                         "date_added": vuln["dateAdded"]}))
    return events


def json_size(events: list[Event]) -> int:
    return len(json.dumps(events, default=str))
