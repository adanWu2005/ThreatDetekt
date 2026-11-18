"""Shared helpers for collectors."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

Event = dict[str, Any]
Sink = Callable[[Event], Awaitable[None]]
log = logging.getLogger("ingestor.collectors")


def utcnow() -> datetime:
    return datetime.now(UTC)


def parse_abusech_time(value: str) -> datetime:
    """abuse.ch timestamps look like '2026-11-12 03:37:21 UTC'."""
    return datetime.strptime(value.removesuffix(" UTC").strip(), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)


def public_ip(value: str | None) -> str | None:
    """The address if it is a routable public IP, else None.

    Threat feeds list private addresses too (misconfigured malware, internal staging). Those must
    never become a `source_ip`: a Docker gateway (172.x) or LAN host would then "match" a feed.
    """
    if not value:
        return None
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip) if ip.is_global and not ip.is_multicast else None


def make_event(
    source_type: str, observed_at: datetime, *, event_id: str, raw_payload: dict[str, Any], **fields: Any
) -> Event:
    event: Event = {"source_type": source_type, "observed_at": observed_at.astimezone(UTC).isoformat(),
                    "event_id": event_id, "raw_payload": raw_payload}
    event.update({k: v for k, v in fields.items() if v not in (None, "")})
    return event


async def poll_forever(
    name: str, fetch: Callable[[], Awaitable[list[Event]]], sink: Sink, stop: asyncio.Event, interval: float
) -> None:
    """Poll a feed until stopped. A failed poll is logged and retried next interval."""
    while not stop.is_set():
        try:
            events = await fetch()
            for event in events:
                await sink(event)
            log.info("%s: polled, %d events", name, len(events))
        except Exception:  # noqa: BLE001 - a feed outage must not stop the other collectors
            log.exception("%s: poll failed", name)
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except TimeoutError:
            pass
