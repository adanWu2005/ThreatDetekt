"""Typed, fail-fast configuration. Secrets live only in backend env vars (PRD 5.7)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _find_env_file() -> str | None:
    """The repo-root .env when running from source; None inside a container, where docker compose
    injects the same variables into the process environment (env_file:)."""
    for parent in Path(__file__).resolve().parents:
        if (parent / "docker-compose.yml").exists() and (parent / ".env").exists():
            return str(parent / ".env")
    return None


_ROOT_ENV = _find_env_file()


class MissingConfigError(RuntimeError):
    """A feature needs a credential that is not configured. We never fall back to fake data."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=_ROOT_ENV, extra="ignore")

    # --- required at startup ---
    database_url: SecretStr
    openai_api_key: SecretStr
    redis_url: str = "redis://localhost:6379/0"
    embedding_model: str = "text-embedding-3-small"
    embedding_dimensions: int = 1536
    # Stay under your OpenAI account's embedding TPM cap (new accounts: 40k).
    embedding_tokens_per_minute: int = 30_000

    # --- required by the feature that uses them (see require()) ---
    supabase_url: str | None = None
    supabase_service_role_key: SecretStr | None = None
    supabase_jwt_secret: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None
    virustotal_api_key: SecretStr | None = None
    greynoise_api_key: SecretStr | None = None  # community API also works unauthenticated
    nvd_api_key: SecretStr | None = None  # optional: raises the NVD rate limit
    abusech_auth_key: SecretStr | None = None
    ingest_hmac_secret: SecretStr | None = None
    cloudflare_api_token: SecretStr | None = None
    cloudflare_zone_id: str | None = None
    resend_api_key: SecretStr | None = None
    alert_email_to: str | None = None
    slack_webhook_url: SecretStr | None = None

    # --- LLM (model IDs are config, never hardcoded at call sites) ---
    llm_triage_model: str = "claude-haiku-5-5"
    llm_investigation_model: str = "claude-sonnet-5-5"
    llm_refusal_fallback: bool = True  # server-side fallback if a safety classifier declines
    agent_max_tool_calls: int = 5  # PRD 5.6: hard cap on tool calls per investigation
    agent_max_tokens: int = 2048  # PRD 5.6: max_tokens per model call
    investigations_per_hour: int = 30  # denial-of-wallet guard across all analysts

    # --- OSINT cost / rate controls (PRD 5.6) ---
    osint_cache_ttl_seconds: int = 12 * 60 * 60
    virustotal_requests_per_minute: int = 4
    virustotal_daily_limit: int = 500
    abuseipdb_daily_limit: int = 1000

    # Extra IPs that must never be proposed for blocking (comma-separated), e.g. your own.
    protected_ips: str = ""

    # --- ingestion & detection (PRD 3.2, 5.7) ---
    ingest_max_body_bytes: int = 1_000_000
    ingest_max_events: int = 200
    ingest_timestamp_skew_seconds: int = 300  # replay window for signed requests
    correlation_window_minutes: int = 30
    triage_per_hour: int = 120  # cap on Haiku triage calls (denial-of-wallet)
    triage_max_tokens: int = 400
    ssh_bruteforce_threshold: int = 5  # failed logins from one IP inside the correlation window
    web_scan_threshold: int = 15  # honeypot requests from one IP inside the correlation window
    auto_investigate: bool = True  # run the agent when a HIGH/CRITICAL incident is created
    auto_investigate_min_severity: str = "HIGH"

    # --- containment & alerting endpoints (base URLs are config, not call-site constants) ---
    cloudflare_api_base: str = "https://api.cloudflare.com/client/v4"
    cloudflare_block_mode: str = "block"  # or managed_challenge
    resend_api_base: str = "https://api.resend.com"
    alert_email_from: str = "ThreatDetekt <onboarding@resend.dev>"
    docker_isolate_label: str = "soc.isolatable"  # only containers carrying label=true may be isolated

    # --- web UI (PRD 3.5) ---
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"  # comma-separated browser origins
    honeypot_url: str = "http://127.0.0.1:8080"  # target of the live attack trigger bar (config only)
    trigger_per_hour: int = 30  # per-analyst cap on trigger-bar actions (denial-of-wallet)
    trigger_wait_seconds: int = 45  # how long a probe waits for its log line to come back via the ingestor

    # --- self-service read-only demo accounts (off by default; see app/demo/service.py) ---
    demo_signup_enabled: bool = False
    demo_account_ttl_hours: int = 24
    demo_per_ip_per_hour: int = 3
    demo_max_active: int = 50
    demo_email_domain: str = "example.com"  # generated addresses are never mailed (accounts are pre-confirmed)
    turnstile_secret_key: SecretStr | None = None  # optional Cloudflare Turnstile bot check (required once set)
    turnstile_verify_url: str = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

    @model_validator(mode="before")
    @classmethod
    def _empty_means_unset(cls, data: Any) -> Any:
        """`KEY=` in .env means "not set", not "set to an empty string"."""
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if not (isinstance(v, str) and v.strip() == "")}
        return data

    @field_validator("supabase_url")
    @classmethod
    def _supabase_origin_only(cls, v: str | None) -> str | None:
        """Accept the REST endpoint (`.../rest/v1/`) or any project URL; keep only scheme://host.

        The JWT issuer (`<origin>/auth/v1`) and the Auth admin API are derived from the origin, so a
        pasted `/rest/v1/` suffix would otherwise silently break authentication.
        """
        if v is None:
            return None
        parts = urlsplit(v.strip())
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("SUPABASE_URL must look like https://<project-ref>.supabase.co")
        return f"{parts.scheme}://{parts.netloc}"

    def require(self, field: str) -> str:
        """Return a secret/config value as str or raise a clear error. Never returns a default."""
        value = getattr(self, field)
        if value is None:
            raise MissingConfigError(
                f"{field.upper()} is not set. Add it to .env (see .env.example); "
                "this platform does not substitute fabricated data."
            )
        if isinstance(value, SecretStr):
            raw = value.get_secret_value()
        else:
            raw = str(value)
        if not raw.strip():
            raise MissingConfigError(f"{field.upper()} is empty in .env.")
        return raw

    def has(self, field: str) -> bool:
        try:
            self.require(field)
        except MissingConfigError:
            return False
        return True


@lru_cache
def get_settings() -> Settings:
    return Settings()  # values come from the environment / .env
