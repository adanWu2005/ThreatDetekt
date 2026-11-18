"""SOC escalation via Resend (HTML email) and Slack/Discord webhook (PRD 3.4).

Incident fields contain attacker-controlled text (URIs, user agents, LLM prose derived from them),
so every value is escaped for the channel it goes to; nothing is interpolated raw.
"""

from __future__ import annotations

import html
import re
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config import Settings

EMAIL_RE = re.compile(r"^[^@\s<>]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")
SLACK_HOST = "hooks.slack.com"
DISCORD_HOSTS = frozenset({"discord.com", "discordapp.com"})


class NotificationError(RuntimeError):
    """No channel could deliver the escalation."""


def _clip(value: object, limit: int = 300) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit] + "…"


def build_html_report(incident: dict[str, Any], logs: list[dict[str, Any]], note: str) -> str:
    esc = html.escape
    techniques = incident.get("mitre_techniques") or []
    rows = "".join(
        "<tr>" + "".join(f"<td>{esc(_clip(v, 160))}</td>" for v in (
            r.get("observed_at"), r.get("source_type"), r.get("source_ip"), r.get("http_method"),
            r.get("request_uri"))) + "</tr>" for r in logs[:15])
    tech_rows = "".join(
        f"<li>{esc(str(t.get('id', '')))} &mdash; {esc(str(t.get('name', '')))}</li>" for t in techniques)
    return (
        "<html><body style=\"font-family:system-ui,sans-serif\">"
        f"<h2>[{esc(str(incident['severity']))}] {esc(_clip(incident['title'], 200))}</h2>"
        f"<p><b>Status:</b> {esc(str(incident['status']))} &nbsp; <b>Target:</b> {esc(str(incident['target_asset']))}"
        f" &nbsp; <b>Primary IoC ({esc(str(incident['ioc_type']))}):</b> {esc(str(incident['primary_ioc']))}</p>"
        f"<p><b>Analyst note:</b> {esc(_clip(note, 500))}</p>"
        f"<h3>Executive summary</h3><p>{esc(_clip(incident.get('ai_executive_summary') or 'Not yet investigated.', 2000))}</p>"
        f"<h3>MITRE ATT&amp;CK</h3><ul>{tech_rows or '<li>None mapped</li>'}</ul>"
        "<h3>Recent telemetry</h3><table border=\"1\" cellpadding=\"4\" cellspacing=\"0\">"
        "<tr><th>Time</th><th>Source</th><th>IP</th><th>Method</th><th>URI</th></tr>"
        f"{rows}</table></body></html>"
    )


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_chat_text(incident: dict[str, Any], note: str) -> str:
    techniques = ", ".join(str(t.get("id", "")) for t in (incident.get("mitre_techniques") or []))
    lines = [
        f"*[{incident['severity']}] {_clip(incident['title'], 200)}*",
        f"Status: {incident['status']} | Target: {incident['target_asset']} | "
        f"IoC ({incident['ioc_type']}): {incident['primary_ioc']}",
        f"MITRE: {techniques or 'none mapped'}",
        f"Summary: {_clip(incident.get('ai_executive_summary') or 'Not yet investigated.', 800)}",
        f"Analyst note: {_clip(note, 300)}",
    ]
    return _slack_escape("\n".join(lines))


async def send_escalation(
    http: httpx.AsyncClient, settings: Settings, incident: dict[str, Any],
    logs: list[dict[str, Any]], note: str,
) -> dict[str, Any]:
    """Send through every configured channel. Raises NotificationError if none succeeded."""
    delivered: dict[str, Any] = {}
    failures: dict[str, str] = {}

    if settings.has("resend_api_key") and settings.has("alert_email_to"):
        to = settings.require("alert_email_to")
        if not EMAIL_RE.fullmatch(to):
            failures["email"] = "ALERT_EMAIL_TO is not a valid address"
        else:
            try:
                resp = await http.post(
                    f"{settings.resend_api_base.rstrip('/')}/emails",
                    headers={"Authorization": f"Bearer {settings.require('resend_api_key')}"},
                    json={"from": settings.alert_email_from, "to": [to],
                          "subject": _clip(f"[{incident['severity']}] {incident['title']}", 150),
                          "html": build_html_report(incident, logs, note)},
                )
                if resp.status_code // 100 == 2:
                    delivered["email"] = {"id": resp.json().get("id")}
                else:
                    failures["email"] = f"Resend HTTP {resp.status_code}: {_clip(resp.text, 200)}"
            except httpx.HTTPError as exc:
                failures["email"] = f"Resend unreachable ({type(exc).__name__})"
    else:
        failures["email"] = "RESEND_API_KEY / ALERT_EMAIL_TO not configured"

    if settings.has("slack_webhook_url"):
        url = settings.require("slack_webhook_url")
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        is_slack = host == SLACK_HOST and parts.path.startswith("/services/")
        is_discord = host in DISCORD_HOSTS and parts.path.startswith("/api/webhooks/")
        if parts.scheme != "https" or not (is_slack or is_discord):
            failures["chat"] = "SLACK_WEBHOOK_URL must be an https Slack or Discord webhook URL"
        else:
            text = build_chat_text(incident, note)
            body: dict[str, Any] = (
                {"text": text} if is_slack else {"content": text[:1900], "allowed_mentions": {"parse": []}})
            try:
                resp = await http.post(url, json=body)
                if resp.status_code // 100 == 2:
                    delivered["chat"] = {"provider": "slack" if is_slack else "discord"}
                else:
                    failures["chat"] = f"webhook HTTP {resp.status_code}"
            except httpx.HTTPError as exc:
                failures["chat"] = f"webhook unreachable ({type(exc).__name__})"
    else:
        failures["chat"] = "SLACK_WEBHOOK_URL not configured"

    if not delivered:
        raise NotificationError("; ".join(f"{k}: {v}" for k, v in failures.items()))
    return {"delivered": delivered, "failed": failures}
