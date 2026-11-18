"""Run the collectors and forward their events to the API.

    python -m ingestor           # run forever (feeds every POLL_INTERVAL_SECONDS)
    python -m ingestor --once    # one poll of every enabled feed, forward, print totals, exit
"""

from __future__ import annotations

import asyncio
import logging
import signal
import sys
from collections.abc import Awaitable, Callable
from functools import partial

import httpx

from ingestor.collectors import feeds
from ingestor.collectors.authlog import run_authlog_collector
from ingestor.collectors.base import Event, poll_forever
from ingestor.collectors.docker_events import run_docker_collector
from ingestor.collectors.nginx import run_nginx_collector
from ingestor.config import USER_AGENT, ConfigError, Settings
from ingestor.forwarder import Dispatcher, Forwarder, ForwardError

log = logging.getLogger("ingestor")


def feed_fetchers(
    settings: Settings, http: httpx.AsyncClient, names: list[str]
) -> dict[str, Callable[[], Awaitable[list[Event]]]]:
    key = settings.abusech_auth_key.get_secret_value() if settings.abusech_auth_key else ""
    table: dict[str, Callable[[], Awaitable[list[Event]]]] = {
        "dshield": partial(feeds.fetch_dshield, http, settings.dshield_top_sources),
        "threatfox": partial(feeds.fetch_threatfox, http, key, settings.feed_lookback_minutes),
        "urlhaus": partial(feeds.fetch_urlhaus, http, key, settings.feed_lookback_minutes),
        "feodo": partial(feeds.fetch_feodo, http),
        "kev": partial(feeds.fetch_kev, http, settings.kev_lookback_days),
    }
    return {n: table[n] for n in names if n in table}


async def run_once(settings: Settings, names: list[str]) -> int:
    secret = settings.ingest_hmac_secret.get_secret_value()  # type: ignore[union-attr]
    async with httpx.AsyncClient(timeout=60, headers={"User-Agent": USER_AGENT}) as feed_http, \
            httpx.AsyncClient(timeout=60) as api_http:
        forwarder = Forwarder(api_http, settings.api_base_url, secret, settings.batch_size)
        for name, fetch in feed_fetchers(settings, feed_http, names).items():
            events = await fetch()
            totals = await forwarder.send(events) if events else {}
            print(f"{name}: fetched {len(events)} -> {totals}")
    return 0


async def run_forever(settings: Settings, names: list[str]) -> int:
    secret = settings.ingest_hmac_secret.get_secret_value()  # type: ignore[union-attr]
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows: Ctrl+C surfaces as KeyboardInterrupt instead
            pass

    async with httpx.AsyncClient(timeout=60, headers={"User-Agent": USER_AGENT}) as feed_http, \
            httpx.AsyncClient(timeout=60) as api_http:
        dispatcher = Dispatcher(Forwarder(api_http, settings.api_base_url, secret, settings.batch_size),
                                settings.batch_size, settings.flush_interval_seconds)
        tasks = [asyncio.create_task(dispatcher.run(stop), name="dispatcher")]
        for name, fetch in feed_fetchers(settings, feed_http, names).items():
            tasks.append(asyncio.create_task(
                poll_forever(name, fetch, dispatcher.put, stop, settings.poll_interval_seconds), name=name))
        if "nginx" in names:
            tasks.append(asyncio.create_task(run_nginx_collector(
                settings.honeypot_container, settings.target_host_name, settings.nginx_backfill_minutes,
                dispatcher.put, stop), name="nginx"))
        if "docker" in names:
            tasks.append(asyncio.create_task(
                run_docker_collector(settings.docker_watch_label, dispatcher.put, stop), name="docker"))
        if "authlog" in names and settings.auth_log_path:
            tasks.append(asyncio.create_task(run_authlog_collector(
                settings.auth_log_path, settings.target_host_name, dispatcher.put, stop), name="authlog"))
        log.info("running collectors: %s", ", ".join(names))
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_EXCEPTION)
            for t in done:
                if t.exception() is not None:
                    raise t.exception()  # type: ignore[misc]
        finally:
            stop.set()
            await asyncio.gather(*tasks, return_exceptions=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)  # request URLs can carry indicators
    args = sys.argv[1:] if argv is None else argv
    try:
        settings = Settings()
        names = settings.validate_for_run()
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    try:
        return asyncio.run(run_once(settings, names) if "--once" in args else run_forever(settings, names))
    except ForwardError as exc:
        print(f"delivery error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0
