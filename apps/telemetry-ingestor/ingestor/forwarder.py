"""Signed, batched, retried delivery to POST /api/v1/ingest/logs (PRD 5.7).

Signature = HMAC_SHA256(secret, f"{timestamp}.".encode() + body) -> `X-Ingest-Signature: sha256=<hex>`.
Retries re-send the identical body; the API de-duplicates on each event's `event_id`, so a retry
after a timeout can never create duplicate telemetry.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

log = logging.getLogger("ingestor.forwarder")
Event = dict[str, Any]


class ForwardError(RuntimeError):
    """Delivery failed permanently (authentication or validation problem, not a transient outage)."""


def compute_signature(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


class Forwarder:
    def __init__(self, http: httpx.AsyncClient, base_url: str, secret: str, batch_size: int = 100) -> None:
        self._http = http
        self._url = base_url.rstrip("/") + "/api/v1/ingest/logs"
        self._secret = secret
        self._batch_size = max(1, min(batch_size, 200))

    async def send(self, events: list[Event]) -> dict[str, int]:
        totals = {"received": 0, "stored": 0, "duplicates": 0, "incidents_created": 0, "incidents_updated": 0}
        for i in range(0, len(events), self._batch_size):
            result = await self._send_batch(events[i : i + self._batch_size])
            for key in totals:
                totals[key] += int(result.get(key, 0))
        return totals

    async def _send_batch(self, batch: list[Event]) -> dict[str, Any]:
        body = json.dumps({"events": batch}, separators=(",", ":"), default=str).encode("utf-8")
        delay = 1.0
        for attempt in range(1, 6):
            timestamp = str(int(time.time()))  # fresh per attempt, so retries stay inside the replay window
            headers = {
                "Content-Type": "application/json",
                "X-Ingest-Timestamp": timestamp,
                "X-Ingest-Signature": compute_signature(self._secret, timestamp, body),
            }
            try:
                resp = await self._http.post(self._url, content=body, headers=headers)
            except httpx.HTTPError as exc:
                log.warning("API unreachable (%s), attempt %d/5", type(exc).__name__, attempt)
            else:
                if resp.status_code == 200:
                    result: dict[str, Any] = resp.json()
                    return result
                if resp.status_code in (401, 403):
                    raise ForwardError("API rejected the signature: INGEST_HMAC_SECRET differs from the API's")
                if resp.status_code in (413, 422):
                    raise ForwardError(f"API rejected the batch (HTTP {resp.status_code}): {resp.text[:300]}")
                log.warning("API returned HTTP %d, attempt %d/5", resp.status_code, attempt)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 30.0)
        raise ForwardError("API unavailable after 5 attempts")


class Dispatcher:
    """Collectors push events here; it flushes batches to the forwarder."""

    def __init__(self, forwarder: Forwarder, batch_size: int, flush_interval: float,
                 on_result: Callable[[dict[str, int]], Awaitable[None] | None] | None = None) -> None:
        self._forwarder = forwarder
        self._batch_size = batch_size
        self._flush_interval = flush_interval
        self._queue: asyncio.Queue[Event] = asyncio.Queue(maxsize=10_000)  # backpressure, never drop
        self._on_result = on_result

    async def put(self, event: Event) -> None:
        await self._queue.put(event)

    async def run(self, stop: asyncio.Event) -> None:
        while not (stop.is_set() and self._queue.empty()):
            batch: list[Event] = []
            deadline = time.monotonic() + self._flush_interval
            while len(batch) < self._batch_size:
                timeout = deadline - time.monotonic()
                if timeout <= 0:
                    break
                try:
                    batch.append(await asyncio.wait_for(self._queue.get(), timeout))
                except TimeoutError:
                    break
            if batch:
                result = await self._forwarder.send(batch)
                log.info("forwarded %d events: %s", len(batch), result)
                if self._on_result is not None:
                    maybe = self._on_result(result)
                    if maybe is not None:
                        await maybe
