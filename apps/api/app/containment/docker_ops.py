"""Local container quarantine via the Docker Engine API (PRD 3.4). No shell, no subprocess.

Isolation = disconnecting the container from its networks. Only containers that explicitly carry
the opt-in label (default `soc.isolatable=true`) may be touched, so a bad proposal can never take
down Redis, the API or the ingestor.
"""

from __future__ import annotations

import asyncio
from typing import Any

import docker
from docker.errors import APIError, DockerException, NotFound

from app.security.validators import HOSTNAME_RE


class IsolationRefused(RuntimeError):
    """Policy refused the operation (not opted-in, host network, already isolated...)."""


class DockerError(RuntimeError):
    """Docker daemon unreachable or the operation failed."""


def _client() -> Any:
    try:
        client = docker.from_env(timeout=15)
        client.ping()
        return client
    except DockerException as exc:
        raise DockerError(f"Docker daemon unreachable ({type(exc).__name__})") from None


def _isolate_sync(name: str, label_key: str) -> dict[str, Any]:
    if not HOSTNAME_RE.fullmatch(name):
        raise IsolationRefused("not a valid container name")
    client = _client()
    try:
        container = client.containers.get(name)
    except NotFound:
        raise IsolationRefused("container not found") from None
    container.reload()
    if (container.labels or {}).get(label_key) != "true":
        raise IsolationRefused(f"container is not opted in for isolation (label {label_key}=true)")
    mode = (container.attrs.get("HostConfig") or {}).get("NetworkMode", "")
    if mode == "host":
        raise IsolationRefused("host-network containers cannot be isolated by network disconnect")

    attached: dict[str, Any] = container.attrs["NetworkSettings"]["Networks"] or {}
    recorded: list[dict[str, Any]] = []
    for net_name, data in attached.items():
        if net_name in {"host", "none"}:
            continue
        ipam = data.get("IPAMConfig") or {}
        recorded.append({
            "network_id": data["NetworkID"], "network_name": net_name,
            # Short ids Docker adds automatically are re-added on connect; keep user-set aliases only.
            "aliases": [a for a in (data.get("Aliases") or []) if not container.id.startswith(a)],
            "ipv4_address": ipam.get("IPv4Address"), "ipv6_address": ipam.get("IPv6Address"),
        })
    if not recorded:
        raise IsolationRefused("container has no network to disconnect (already isolated?)")

    done: list[dict[str, Any]] = []
    try:
        for net in recorded:
            client.networks.get(net["network_id"]).disconnect(container, force=False)
            done.append(net)
    except (APIError, NotFound) as exc:
        _reconnect(client, container, done)  # leave the container as we found it
        raise DockerError(f"network disconnect failed: {exc.explanation or type(exc).__name__}") from None
    return {"container_id": container.id, "container_name": name, "networks": recorded}


def _reconnect(client: Any, container: Any, networks: list[dict[str, Any]]) -> None:
    for net in networks:
        kwargs: dict[str, Any] = {"aliases": net.get("aliases") or None}
        if net.get("ipv4_address"):
            kwargs["ipv4_address"] = net["ipv4_address"]
        if net.get("ipv6_address"):
            kwargs["ipv6_address"] = net["ipv6_address"]
        client.networks.get(net["network_id"]).connect(container, **kwargs)


def _restore_sync(result: dict[str, Any]) -> dict[str, Any]:
    client = _client()
    try:
        container = client.containers.get(result["container_id"])
    except NotFound:
        raise DockerError("container no longer exists; nothing to restore") from None
    current = set((container.attrs["NetworkSettings"]["Networks"] or {}).keys())
    todo = [n for n in result["networks"] if n["network_name"] not in current]
    try:
        _reconnect(client, container, todo)
    except (APIError, NotFound) as exc:
        raise DockerError(f"network reconnect failed: {exc.explanation or type(exc).__name__}") from None
    return {"container_id": result["container_id"], "reconnected": [n["network_name"] for n in todo]}


async def isolate_container(name: str, label_key: str) -> dict[str, Any]:
    return await asyncio.to_thread(_isolate_sync, name, label_key)


async def restore_container(result: dict[str, Any]) -> dict[str, Any]:
    return await asyncio.to_thread(_restore_sync, result)
