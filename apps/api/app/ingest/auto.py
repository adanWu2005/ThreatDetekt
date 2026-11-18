"""Kick off the AI investigation when ingestion opens a HIGH/CRITICAL incident (PRD 3.3).

Cost is bounded twice: only incidents at/above `auto_investigate_min_severity`, and the agent's own
hourly budget + per-incident lock (a rejected run just emits an `error` event that we log).
"""

from __future__ import annotations

import asyncio
import logging
import uuid

import anthropic
from fastapi import FastAPI

from app.agent.loop import AgentDeps, investigate
from app.ingest.service import severity_at_least

log = logging.getLogger("soc.auto_investigate")


def make_incident_hook(app: FastAPI, llm: anthropic.AsyncAnthropic | None):  # type: ignore[no-untyped-def]
    settings = app.state.settings
    tasks: set[asyncio.Task[None]] = app.state.background_tasks

    async def run(incident_id: uuid.UUID) -> None:
        assert llm is not None
        deps = AgentDeps(settings=settings, pool=app.state.pool, redis=app.state.redis,
                         tools=app.state.tool_context, llm=llm)
        try:
            async for ev in investigate(deps, incident_id):
                if ev["event"] == "error":
                    log.warning("auto-investigation of %s failed: %s", incident_id, ev["data"].get("message"))
        except Exception:  # noqa: BLE001 - a background task must never take the API down
            log.exception("auto-investigation of %s crashed", incident_id)

    def hook(incident_id: uuid.UUID, severity: str) -> None:
        if llm is None or not settings.auto_investigate:
            return
        if not severity_at_least(severity, settings.auto_investigate_min_severity):
            return
        task = asyncio.create_task(run(incident_id))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    return hook
