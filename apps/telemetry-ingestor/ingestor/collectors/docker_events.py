"""Real Docker daemon events for monitored containers (PRD 1, stream 2).

Read-only: this collector only consumes the event stream. An `exec_create` of a shell inside a
monitored container is exactly the "unauthorized shell" signal the API turns into an incident.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from datetime import UTC, datetime
from typing import Any

import docker
from docker.errors import DockerException

from ingestor.collectors.base import Event, Sink, make_event

log = logging.getLogger("ingestor.docker")
FORWARDED_ACTIONS = frozenset({"exec_create", "exec_start", "oom", "die", "start", "kill"})
_MAX_CMD = 2000


def normalize_event(ev: dict[str, Any]) -> Event | None:
    """One Docker event dict -> ingest event (None if it is not one we forward)."""
    if ev.get("Type") != "container":
        return None
    raw_action = str(ev.get("Action", ""))
    action, _, command = raw_action.partition(":")
    action = action.strip()
    if action not in FORWARDED_ACTIONS:
        return None
    actor = ev.get("Actor") or {}
    attrs: dict[str, Any] = actor.get("Attributes") or {}
    name = str(attrs.get("name") or "")
    if not name:
        return None
    nano = int(ev.get("timeNano") or int(ev.get("time", 0)) * 1_000_000_000)
    observed = datetime.fromtimestamp(nano / 1e9, tz=UTC)
    payload: dict[str, Any] = {
        "docker_action": action, "container_id": actor.get("ID"), "image": attrs.get("image"),
    }
    if command.strip():
        payload["exec_command"] = command.strip()[:_MAX_CMD]
    for key in ("exitCode", "execID", "signal"):
        if key in attrs:
            payload[key] = attrs[key]
    return make_event(
        "docker_event", observed, event_id=f"{actor.get('ID')}:{nano}:{action}", target_host=name,
        raw_payload=payload)


async def run_docker_collector(watch_label: str, sink: Sink, stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=5000)
    halt = threading.Event()

    def reader() -> None:
        while not halt.is_set():
            try:
                client = docker.from_env(timeout=None)
                filters = {"type": "container", "label": f"{watch_label}=true"}
                log.info("watching Docker events for containers labelled %s=true", watch_label)
                for ev in client.events(decode=True, filters=filters):
                    if halt.is_set():
                        return
                    asyncio.run_coroutine_threadsafe(queue.put(ev), loop).result()
            except DockerException as exc:
                log.warning("Docker event stream lost (%s); retrying in 5s", type(exc).__name__)
            halt.wait(5)

    threading.Thread(target=reader, name="docker-events-reader", daemon=True).start()
    try:
        while not stop.is_set():
            try:
                ev = await asyncio.wait_for(queue.get(), timeout=1.0)
            except TimeoutError:
                continue
            event = normalize_event(ev)
            if event is not None:
                await sink(event)
    finally:
        halt.set()
