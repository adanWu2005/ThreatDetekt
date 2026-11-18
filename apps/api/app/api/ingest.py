"""POST /api/v1/ingest/logs - HMAC-authenticated telemetry webhook (PRD 3.2, 5.7)."""

from __future__ import annotations

import logging

import anthropic
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError

from app.config import MissingConfigError
from app.ingest.auto import make_incident_hook
from app.ingest.models import IngestBatch, IngestResponse
from app.ingest.service import IngestDeps, ingest_events
from app.ingest.signature import (
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    SignatureError,
    verify_signature,
)

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])
log = logging.getLogger("soc.ingest")


async def _read_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > limit:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Request body too large")
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Request body too large")
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/logs", response_model=IngestResponse)
async def ingest_logs(request: Request) -> IngestResponse:
    state = request.app.state
    settings = state.settings
    try:
        secret = settings.require("ingest_hmac_secret")
    except MissingConfigError as exc:  # misconfiguration, not a client error: never accept unsigned
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Ingestion is not configured") from exc

    body = await _read_body(request, settings.ingest_max_body_bytes)
    try:
        verify_signature(
            secret,
            signature=request.headers.get(SIGNATURE_HEADER),
            timestamp=request.headers.get(TIMESTAMP_HEADER),
            body=body,
            max_skew_seconds=settings.ingest_timestamp_skew_seconds,
        )
    except SignatureError as exc:
        log.warning("ingest rejected (%s) from %s", exc, request.client.host if request.client else "?")
        # Same response for every failure reason: no oracle for an attacker probing the secret.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid signature") from None

    try:
        batch = IngestBatch.model_validate_json(body)
    except ValidationError as exc:
        # Report where and why, never echo the submitted values back.
        problems = [{"loc": [str(p) for p in e["loc"]], "msg": e["msg"]} for e in exc.errors()[:20]]
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, problems) from None
    if len(batch.events) > settings.ingest_max_events:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            f"At most {settings.ingest_max_events} events per request")

    llm: anthropic.AsyncAnthropic | None = state.llm
    deps = IngestDeps(settings=settings, pool=state.pool, redis=state.redis, llm=llm,
                      on_incident_created=make_incident_hook(request.app, llm))
    return await ingest_events(deps, batch.events)
