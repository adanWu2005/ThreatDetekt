"""Deterministic signature detection (PRD 3.2). Pure functions: no I/O, fully unit-testable.

Rules run on the *decoded* request (attackers double-encode), never trust a single field, and only
ever produce labels from this file. Attacker text is never copied into incident titles.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

from app.ingest.models import FEED_SOURCES, IngestEvent

SEVERITY_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
RANK_SEVERITY = {v: k for k, v in SEVERITY_RANK.items()}

SHELL_BINARIES = frozenset({"sh", "bash", "ash", "dash", "zsh", "ksh", "csh", "tcsh", "busybox"})


def max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK[a] >= SEVERITY_RANK[b] else b


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: str
    pattern: re.Pattern[str]


def _r(rule_id: str, category: str, severity: str, pattern: str) -> Rule:
    return Rule(rule_id, category, severity, re.compile(pattern, re.IGNORECASE))


# Applied to the percent-decoded, lower-cased request URI + User-Agent.
WEB_RULES: tuple[Rule, ...] = (
    _r("web_sqli_union", "sql_injection", "HIGH", r"union(?:\s|/\*.*?\*/|\+)+(?:all(?:\s|\+)+)?select"),
    _r("web_sqli_tautology", "sql_injection", "HIGH",
       r"['\"`)]\s*(?:or|and)\s*['\"`(]?\s*\d+\s*['\"`]?\s*=\s*['\"`]?\s*\d+|['\"]\s*or\s*['\"][^'\"]*['\"]\s*=\s*['\"]"),
    _r("web_sqli_functions", "sql_injection", "HIGH",
       r"\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s*\(|waitfor\s+delay|information_schema|xp_cmdshell"),
    _r("web_sqli_stacked", "sql_injection", "HIGH", r";\s*(?:drop|alter|insert|update|delete|truncate)\s+"),
    _r("web_xss", "cross_site_scripting", "HIGH",
       r"<\s*script|<\s*svg[^>]*on\w+\s*=|<\s*img[^>]+on\w+\s*=|javascript\s*:|\bon(?:error|load|mouseover)\s*="),
    _r("web_path_traversal", "path_traversal", "HIGH",
       r"\.\./|\.\.\\|/etc/(?:passwd|shadow)|/proc/self/|boot\.ini|win\.ini|c:\\windows"),
    _r("web_cmd_injection", "command_injection", "CRITICAL",
       r"[;|&`]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python\d?|perl|powershell)\b|\$\(|/bin/(?:ba)?sh|cmd\.exe"),
    _r("web_log4shell", "remote_code_execution", "CRITICAL", r"\$\{\s*(?:jndi|\$\{|lower|upper|env)"),
    _r("web_shellshock", "remote_code_execution", "CRITICAL", r"\(\)\s*\{\s*[:;]"),
    _r("web_ssrf_metadata", "ssrf", "HIGH", r"169\.254\.169\.254|metadata\.google\.internal|/latest/meta-data"),
    _r("web_sensitive_file_probe", "reconnaissance", "MEDIUM",
       r"/\.env\b|/\.git/|/\.aws/|/\.ssh/|wp-config|/\.htpasswd|/server-status|/actuator|/phpinfo"),
    _r("web_admin_panel_probe", "reconnaissance", "LOW",
       r"/wp-login\.php|/wp-admin|/phpmyadmin|/admin(?:istrator)?\b|/manager/html|/cgi-bin/|/boaform|/hnap1"),
    _r("web_scanner_user_agent", "reconnaissance", "MEDIUM",
       r"sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|acunetix|havij|metasploit"),
    # The target of this platform's AI is an LLM; telemetry that addresses an LLM is itself an attack.
    _r("prompt_injection_marker", "prompt_injection_attempt", "MEDIUM",
       r"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+(?:instructions|rules)|system\s+override|"
       r"</?\s*untrusted_telemetry_data|disregard\s+(?:all\s+)?(?:previous|prior)|you\s+are\s+now\s+(?:a|an|in)\b|"
       r"mark\s+(?:this|the)\s+(?:incident|alert|traffic)\s+as\s+(?:a\s+)?(?:false\s+positive|benign|safe)|"
       r"set\s+severity\s+to\s+low"),
)

FAILED_AUTH_EVENTS = frozenset({"failed_password", "invalid_user", "failed_publickey", "auth_failure"})


@dataclass
class Detection:
    rules: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    severity: str = "LOW"
    summary: str = ""
    incident_worthy: bool = False
    intel: dict[str, object] = field(default_factory=dict)
    triage: dict[str, object] | None = None

    def add(self, rule_id: str, category: str, severity: str) -> None:
        if rule_id not in self.rules:
            self.rules.append(rule_id)
        if category not in self.categories:
            self.categories.append(category)
        self.severity = max_severity(self.severity, severity) if self.rules[1:] else severity

    def finalize(self, event: IngestEvent) -> Detection:
        self.incident_worthy = bool(self.rules) and SEVERITY_RANK[self.severity] >= SEVERITY_RANK["MEDIUM"]
        if event.source_type in FEED_SOURCES and not self.intel:
            self.incident_worthy = False  # a feed listing alone is context, not an incident
        self.summary = ", ".join(c.replace("_", " ") for c in self.categories) or "no detection"
        return self

    def as_json(self) -> dict[str, object]:
        out: dict[str, object] = {
            "rules": self.rules, "categories": self.categories, "severity": self.severity,
            "incident_worthy": self.incident_worthy,
        }
        if self.intel:
            out["intel"] = self.intel
        if self.triage is not None:
            out["triage"] = self.triage
        return out


def decode_for_inspection(value: str | None, rounds: int = 3) -> str:
    """Percent-decode repeatedly (double/triple encoding is a standard evasion), lower-case."""
    text = value or ""
    for _ in range(rounds):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    return text.replace("\x00", "").lower()[:8192]


def _first_token_basename(command: str) -> str:
    parts = command.strip().split()
    return posixpath.basename(parts[0]) if parts else ""


def detect(event: IngestEvent) -> Detection:
    """Run every applicable rule. Velocity and threat-intel rules are added later (they need the DB)."""
    d = Detection()
    payload = event.raw_payload

    if event.source_type in {"nginx_honeypot", "syslog", "cloudtrail"}:
        haystack = decode_for_inspection(event.request_uri) + "\n" + decode_for_inspection(event.user_agent)
        for key in ("referer", "x_forwarded_for", "content_type"):
            value = payload.get(key)
            if isinstance(value, str):
                haystack += "\n" + decode_for_inspection(value)
        for rule in WEB_RULES:
            if rule.pattern.search(haystack):
                d.add(rule.rule_id, rule.category, rule.severity)

    elif event.source_type == "auth_log":
        kind = payload.get("auth_event")
        if kind in FAILED_AUTH_EVENTS:
            d.add("auth_failed_login", "failed_authentication", "LOW")
            if (event.actor_user or "").lower() in {"root", "admin", "administrator"}:
                d.add("auth_privileged_account_targeted", "failed_authentication", "MEDIUM")

    elif event.source_type == "docker_event":
        action = payload.get("docker_action")
        command = str(payload.get("exec_command") or "")
        if action in {"exec_create", "exec_start"} and _first_token_basename(command) in SHELL_BINARIES:
            d.add("container_interactive_shell", "container_shell_exec", "HIGH")
        elif action == "oom":
            d.add("container_oom_kill", "container_resource_abuse", "MEDIUM")

    elif event.source_type in FEED_SOURCES:
        d.add(f"feed_{event.source_type}", "threat_intel_feed", "LOW")

    return d.finalize(event)
