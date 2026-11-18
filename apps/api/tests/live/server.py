"""Run the real FastAPI app on a real socket so the real ingestor forwarder can talk to it."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import pytest
import uvicorn

from tests.live.support import load_settings_or_skip


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextmanager
def running_api(*, auto_investigate: bool, extra_env: dict[str, str] | None = None) -> Iterator[str]:
    """Yield the base URL of the real app (real DB, real Redis, real LLM client when keyed)."""
    load_settings_or_skip()
    mp = pytest.MonkeyPatch()
    mp.setenv("AUTO_INVESTIGATE", "true" if auto_investigate else "false")
    for key, value in (extra_env or {}).items():
        mp.setenv(key, value)
    from app.config import get_settings

    get_settings.cache_clear()
    from app.main import app

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, name="uvicorn-test", daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not server.started:
        if not thread.is_alive() or time.monotonic() > deadline:
            mp.undo()
            get_settings.cache_clear()
            pytest.skip("API server failed to start (database / Redis reachable?)")
        time.sleep(0.1)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(15)
        mp.undo()
        get_settings.cache_clear()
