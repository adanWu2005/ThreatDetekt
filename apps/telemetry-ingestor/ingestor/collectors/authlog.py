"""sshd / Linux auth.log collector (PRD 3.2): tails a real auth log file, emits authentication events.

Handles both classic syslog timestamps (`Nov 12 03:04:26`) and RFC 3339 (`2026-11-12T03:04:26+00:00`).
Opt-in: set AUTH_LOG_PATH (e.g. /var/log/auth.log). There is no fabricated fallback if the file is absent.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
from datetime import UTC, datetime
from pathlib import Path

from ingestor.collectors.base import Event, Sink, make_event, utcnow

log = logging.getLogger("ingestor.authlog")

_TS_RFC3339 = re.compile(r"^(\d{4}-\d{2}-\d{2}T\S+)\s")
_TS_SYSLOG = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s")
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("failed_password", re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("failed_publickey", re.compile(r"Failed publickey for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("invalid_user", re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")),
    ("auth_failure", re.compile(r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)")),
    ("accepted", re.compile(r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")),
)


def _parse_time(line: str) -> datetime:
    m = _TS_RFC3339.match(line)
    if m:
        try:
            dt = datetime.fromisoformat(m.group(1))
            if dt.tzinfo is not None:
                return dt
        except ValueError:
            pass
    m = _TS_SYSLOG.match(line)
    if m:
        now = utcnow()
        try:
            dt = datetime.strptime(f"{now.year} {m.group(1)}", "%Y %b %d %H:%M:%S").astimezone()
            return dt if dt <= now else dt.replace(year=now.year - 1)
        except ValueError:
            pass
    return utcnow()  # lines without a timestamp (e.g. container stdout): observed now


def parse_auth_line(line: str, *, target_host: str, position: str) -> Event | None:
    # No "sshd" prefix requirement: `sshd -e` (container stderr) omits the syslog header, and these
    # phrases are specific enough on their own.
    for kind, pattern in _PATTERNS:
        m = pattern.search(line)
        if m is None:
            continue
        try:
            ip = str(ipaddress.ip_address(m.group("ip")))
        except ValueError:
            return None
        user = m.group("user")
        payload = {"auth_event": kind, "service": "sshd", "port": m.groupdict().get("port")}
        if kind == "accepted":
            payload["auth_method"] = m.group("method")
        return make_event(
            "auth_log", _parse_time(line).astimezone(UTC), event_id=position, source_ip=ip,
            target_host=target_host, actor_user=user[:128] or None, raw_payload=payload)
    return None


async def run_authlog_collector(path: str, target_host: str, sink: Sink, stop: asyncio.Event) -> None:
    """Tail `path` from its current end; survive rotation/truncation."""
    p = Path(path)
    while not stop.is_set() and not p.exists():
        log.warning("auth log %s does not exist yet", p)
        await _sleep(stop, 10)
    if stop.is_set():
        return
    handle = p.open("r", encoding="utf-8", errors="replace")
    inode = os.fstat(handle.fileno()).st_ino
    handle.seek(0, os.SEEK_END)
    try:
        while not stop.is_set():
            offset = handle.tell()
            line = handle.readline()
            if line and line.endswith("\n"):
                event = parse_auth_line(line, target_host=target_host, position=f"{p}:{inode}:{offset}")
                if event is not None:
                    await sink(event)
                continue
            if line:  # partial line: wait for the rest
                handle.seek(offset)
            try:
                st = p.stat()
                if st.st_ino != inode or st.st_size < offset:  # rotated or truncated
                    handle.close()
                    handle = p.open("r", encoding="utf-8", errors="replace")
                    inode = os.fstat(handle.fileno()).st_ino
                    continue
            except FileNotFoundError:
                pass
            await _sleep(stop, 1)
    finally:
        handle.close()


async def _sleep(stop: asyncio.Event, seconds: float) -> None:
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
    except TimeoutError:
        pass
