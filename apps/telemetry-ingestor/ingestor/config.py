"""Ingestor configuration. Fails loudly at startup when an enabled collector lacks its credential."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _find_env_file() -> str | None:
    """The repo-root .env when running from source; None inside a container, where docker compose
    injects the same variables into the process environment (env_file:)."""
    for parent in Path(__file__).resolve().parents:
        if (parent / "docker-compose.yml").exists() and (parent / ".env").exists():
            return str(parent / ".env")
    return None


_ROOT_ENV = _find_env_file()

ALL_COLLECTORS = ("dshield", "threatfox", "urlhaus", "feodo", "kev", "nginx", "docker", "authlog")
USER_AGENT = "threatdetekt-telemetry-ingestor/0.1"


class ConfigError(RuntimeError):
    pass


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=_ROOT_ENV, extra="ignore")

    api_base_url: str = "http://localhost:8000"
    ingest_hmac_secret: SecretStr | None = None
    abusech_auth_key: SecretStr | None = None

    # Which collectors to run. authlog is opt-in because it needs a real auth.log path.
    collectors: str = "dshield,threatfox,urlhaus,feodo,kev,nginx,docker"
    poll_interval_seconds: int = 60  # PRD 1: live feeds are polled every 60 seconds
    feed_lookback_minutes: int = 60  # ThreatFox/URLhaus: IoCs first seen in the last hour
    kev_lookback_days: int = 7
    dshield_top_sources: int = 100
    batch_size: int = 100
    flush_interval_seconds: float = 2.0

    # Honeypot / container telemetry
    target_host_name: str = "soc-honeypot"  # recorded as target_host (never taken from the request)
    honeypot_container: str = "soc-honeypot"
    nginx_backfill_minutes: int = 10  # replayed on start; event ids make this idempotent
    docker_watch_label: str = "soc.watch"  # containers labelled <label>=true are monitored
    auth_log_path: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _empty_means_unset(cls, data: Any) -> Any:
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if not (isinstance(v, str) and v.strip() == "")}
        return data

    def enabled(self) -> list[str]:
        names = [c.strip().lower() for c in self.collectors.split(",") if c.strip()]
        unknown = sorted(set(names) - set(ALL_COLLECTORS))
        if unknown:
            raise ConfigError(f"unknown collector(s): {', '.join(unknown)}; valid: {', '.join(ALL_COLLECTORS)}")
        return names

    def validate_for_run(self) -> list[str]:
        """Return enabled collectors, or raise naming exactly what is missing. No silent fallbacks."""
        names = self.enabled()
        if not names:
            raise ConfigError("no collectors enabled (COLLECTORS is empty)")
        if self.ingest_hmac_secret is None:
            raise ConfigError("INGEST_HMAC_SECRET is not set; the API rejects unsigned telemetry")
        if self.abusech_auth_key is None and {"threatfox", "urlhaus"} & set(names):
            raise ConfigError(
                "ABUSECH_AUTH_KEY is not set but threatfox/urlhaus are enabled "
                "(free key from auth.abuse.ch), or remove them from COLLECTORS")
        if "authlog" in names and not self.auth_log_path:
            raise ConfigError("authlog is enabled but AUTH_LOG_PATH is not set")
        return names
