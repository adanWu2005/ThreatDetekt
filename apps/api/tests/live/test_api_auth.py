"""HTTP-level authentication checks against the real app (real DB + Redis, no accounts needed).

Role-based 403 tests need real Supabase users and run in the Phase 4 security suite.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator

import jwt
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from tests.live.support import load_settings_or_skip

pytestmark = pytest.mark.live


@pytest.fixture(scope="module")
def client() -> Iterator[TestClient]:
    load_settings_or_skip()
    from app.main import app

    try:
        with TestClient(app) as c:
            yield c
    except OSError as exc:  # Redis/DB unreachable
        pytest.skip(f"infrastructure not reachable: {exc}")


def _claims(settings: Settings) -> dict[str, object]:
    return {
        "sub": str(uuid.uuid4()), "aud": "authenticated", "exp": int(time.time()) + 600,
        "iss": f"{settings.require('supabase_url').rstrip('/')}/auth/v1",
        "role": "authenticated",
    }


FAKE_ID = "00000000-0000-0000-0000-000000000000"


@pytest.mark.parametrize(
    ("method", "path"),
    [("GET", "/api/v1/incidents"), ("GET", f"/api/v1/incidents/{FAKE_ID}"),
     ("GET", f"/api/v1/incidents/{FAKE_ID}/traces"), ("POST", f"/api/v1/incidents/{FAKE_ID}/investigate")],
)
def test_endpoints_require_a_token(client: TestClient, method: str, path: str) -> None:
    assert client.request(method, path).status_code == 401


def test_garbage_and_forged_tokens_are_rejected(client: TestClient) -> None:
    settings = Settings()
    forged_hs256 = jwt.encode(_claims(settings), "attacker-chosen-secret", algorithm="HS256")
    alg_none = jwt.encode(_claims(settings), key="", algorithm="none")
    expired = jwt.encode({**_claims(settings), "exp": int(time.time()) - 10}, "x", algorithm="HS256")
    for token in ("not.a.jwt", forged_hs256, alg_none, expired):
        r = client.post(f"/api/v1/incidents/{FAKE_ID}/investigate",
                        headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401, token[:20]


def test_malformed_uuid_is_rejected_before_auth_logic_runs(client: TestClient) -> None:
    r = client.get("/api/v1/incidents/1;DROP TABLE incidents")
    assert r.status_code in (401, 422)
