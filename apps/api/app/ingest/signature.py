"""HMAC-SHA256 request signing for the ingest webhook (PRD 5.7).

Signature = HMAC_SHA256(secret, f"{timestamp}.".encode() + raw_body), sent as
`X-Ingest-Signature: sha256=<hex>` with `X-Ingest-Timestamp: <unix seconds>`. Binding the timestamp
into the MAC and bounding its skew makes captured requests useless for replay.
"""

from __future__ import annotations

import hashlib
import hmac
import time

SIGNATURE_HEADER = "X-Ingest-Signature"
TIMESTAMP_HEADER = "X-Ingest-Timestamp"


class SignatureError(Exception):
    """Request is unauthenticated. The message is for server logs only, not for the client."""


def compute_signature(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def verify_signature(
    secret: str,
    *,
    signature: str | None,
    timestamp: str | None,
    body: bytes,
    max_skew_seconds: int,
    now: float | None = None,
) -> None:
    if not signature or not timestamp:
        raise SignatureError("missing signature or timestamp header")
    if not timestamp.isascii() or not timestamp.isdigit() or len(timestamp) > 12:
        raise SignatureError("malformed timestamp")
    current = time.time() if now is None else now
    if abs(current - int(timestamp)) > max_skew_seconds:
        raise SignatureError("timestamp outside the allowed window")
    expected = compute_signature(secret, timestamp, body)
    if not hmac.compare_digest(expected.encode("ascii"), signature.encode("utf-8", "replace")):
        raise SignatureError("signature mismatch")
