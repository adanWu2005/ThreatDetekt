from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.knowledge.kev import CISA_KEV_URL
from app.knowledge.mitre import MITRE_ENTERPRISE_URL


def _download(url: str) -> dict[str, Any]:
    # Real datasets, fetched live. No fixtures, no recorded cassettes.
    resp = httpx.get(url, follow_redirects=True, timeout=httpx.Timeout(300.0, connect=20.0))
    resp.raise_for_status()
    data: dict[str, Any] = resp.json()
    return data


@pytest.fixture(scope="session")
def mitre_bundle() -> dict[str, Any]:
    return _download(MITRE_ENTERPRISE_URL)


@pytest.fixture(scope="session")
def kev_catalog() -> dict[str, Any]:
    return _download(CISA_KEV_URL)
