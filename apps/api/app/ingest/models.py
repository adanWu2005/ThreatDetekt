"""Wire format of POST /api/v1/ingest/logs. Everything here is attacker-influenced until validated."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.security.validators import parse_ip, validate_cve_id, validate_sha256

SourceType = Literal[
    "nginx_honeypot", "auth_log", "docker_event", "syslog", "cloudtrail",
    "dshield_live", "threatfox_live", "urlhaus_live", "feodo_live", "cisa_kev_live",
]
LOCAL_SOURCES: frozenset[str] = frozenset(
    {"nginx_honeypot", "auth_log", "docker_event", "syslog", "cloudtrail"}
)
FEED_SOURCES: frozenset[str] = frozenset(
    {"dshield_live", "threatfox_live", "urlhaus_live", "feodo_live", "cisa_kev_live"}
)
MAX_RAW_PAYLOAD_BYTES = 32_768


class IngestEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_type: SourceType
    observed_at: datetime
    # Stable identity chosen by the sender (feed record id, file offset...). Retries of the same
    # batch therefore never create duplicate rows. Namespaced by source_type server-side.
    event_id: str | None = Field(default=None, min_length=1, max_length=256)
    source_ip: str | None = None
    target_host: str | None = Field(default=None, max_length=255)
    http_method: str | None = Field(default=None, max_length=16)
    request_uri: str | None = Field(default=None, max_length=4096)
    user_agent: str | None = Field(default=None, max_length=1024)
    actor_user: str | None = Field(default=None, max_length=128)
    file_hash_sha256: str | None = None
    cve_id: str | None = None
    raw_payload: dict[str, Any]

    @field_validator("observed_at")
    @classmethod
    def _aware_and_not_future(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("observed_at must include a timezone")
        v = v.astimezone(UTC)
        if v > datetime.now(UTC) + timedelta(minutes=5):
            raise ValueError("observed_at is in the future")
        return v

    @field_validator("source_ip")
    @classmethod
    def _valid_ip(cls, v: str | None) -> str | None:
        return None if v is None else str(parse_ip(v))

    @field_validator("file_hash_sha256")
    @classmethod
    def _valid_hash(cls, v: str | None) -> str | None:
        return None if v is None else validate_sha256(v).lower()

    @field_validator("cve_id")
    @classmethod
    def _valid_cve(cls, v: str | None) -> str | None:
        return None if v is None else validate_cve_id(v)

    @field_validator("raw_payload")
    @classmethod
    def _bounded_payload(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(v, default=str)) > MAX_RAW_PAYLOAD_BYTES:
            raise ValueError(f"raw_payload exceeds {MAX_RAW_PAYLOAD_BYTES} bytes")
        return v

    def fingerprint(self) -> str:
        """Idempotency key. Uses the sender's event_id when given, else the full event content."""
        if self.event_id is not None:
            identity = f"{self.source_type}\x1f{self.event_id}"
        else:
            identity = self.source_type + "\x1f" + json.dumps(
                self.model_dump(mode="json", exclude={"event_id"}), sort_keys=True, default=str
            )
        return hashlib.sha256(identity.encode("utf-8")).hexdigest()


class IngestBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[IngestEvent] = Field(min_length=1)


class EventResult(BaseModel):
    fingerprint: str
    outcome: Literal["stored", "duplicate"]
    incident_id: str | None = None
    severity: str | None = None
    rules: list[str] = Field(default_factory=list)


class IngestResponse(BaseModel):
    received: int
    stored: int
    duplicates: int
    incidents_created: int
    incidents_updated: int
    triage: dict[str, int]
    results: list[EventResult]
