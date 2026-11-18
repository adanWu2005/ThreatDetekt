from __future__ import annotations

from collections.abc import AsyncIterator

import pytest_asyncio

from tests.live.containment_support import admin, auditor, deps, lab, responder  # noqa: F401  (fixtures)
from tests.live.support import LiveEnv, build_env


@pytest_asyncio.fixture
async def env() -> AsyncIterator[LiveEnv]:
    async for e in build_env():
        yield e
