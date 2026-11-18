"""Honeypot access logs (PRD 1, stream 2). Follows the real Nginx container's JSON access log.

The log line is parsed, never evaluated. `target_host` comes from our own configuration, not from
the (attacker-controlled) Host header, so incident titles and correlation cannot be spoofed.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import threading
from datetime import datetime, timedelta
from typing import Any

import docker
from docker.errors import DockerException

from ingestor.collectors.base import Event, Sink, make_event, public_ip, utcnow

log = logging.getLogger("ingestor.nginx")
_MAX_UA = 1024


def parse_access_line(line: str, *, target_host: str, position: str) -> Event | None:
    """One honeypot_json log line -> ingest event, or None for anything that is not such a line."""
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        rec: dict[str, Any] = json.loads(line)
        observed = datetime.fromisoformat(str(rec["time"]))
        remote = str(rec["remote_addr"])
        method, uri = str(rec["method"]), str(rec["request_uri"])
    except (ValueError, KeyError, TypeError):
        return None
    if observed.tzinfo is None:
        return None
    event_id = hashlib.sha256(f"{position}\x1f{line}".encode()).hexdigest()
    ip = public_ip(remote)
    # A private/loopback client (e.g. curl from this machine through Docker NAT) is still real
    # telemetry; keep it. Only reject strings that are not IP addresses at all.
    source_ip = ip or _any_ip(remote)
    return make_event(
        "nginx_honeypot", observed, event_id=event_id, source_ip=source_ip, target_host=target_host,
        http_method=method[:16], request_uri=uri[:4096], user_agent=str(rec.get("user_agent", ""))[:_MAX_UA],
        raw_payload={k: rec[k] for k in ("status", "bytes_sent", "protocol", "host", "referer",
                                          "content_type", "x_forwarded_for", "request_length") if k in rec})


def _any_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def split_docker_log_line(raw: bytes) -> tuple[str, str]:
    """`timestamps=True` prefixes each line with an RFC3339Nano time and a space."""
    text = raw.decode("utf-8", "replace").rstrip("\r\n")
    ts, _, rest = text.partition(" ")
    return ts, rest


async def run_nginx_collector(
    container_name: str, target_host: str, backfill_minutes: int, sink: Sink, stop: asyncio.Event
) -> None:
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue(maxsize=5000)
    halt = threading.Event()

    def reader() -> None:
        since = utcnow() - timedelta(minutes=max(backfill_minutes, 0))
        while not halt.is_set():
            try:
                client = docker.from_env(timeout=None)
                container = client.containers.get(container_name)
                log.info("following logs of container %s since %s", container_name, since.isoformat())
                for raw in container.logs(stream=True, follow=True, timestamps=True, since=since):
                    if halt.is_set():
                        return
                    asyncio.run_coroutine_threadsafe(queue.put(split_docker_log_line(raw)), loop).result()
                    since = utcnow() - timedelta(seconds=2)  # resume point; replays are idempotent
            except DockerException as exc:
                log.warning("cannot follow %s (%s); retrying in 5s", container_name, type(exc).__name__)
            halt.wait(5)  # container restarted or daemon blip: reconnect

    thread = threading.Thread(target=reader, name="nginx-log-reader", daemon=True)
    thread.start()
    try:
        while not stop.is_set():
            try:
                ts, line = await asyncio.wait_for(queue.get(), timeout=1.0)
            except TimeoutError:
                continue
            event = parse_access_line(line, target_host=target_host, position=ts)
            if event is not None:
                await sink(event)
    finally:
        halt.set()
