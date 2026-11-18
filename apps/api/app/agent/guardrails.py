"""Code-level guardrails applied to whatever the LLM proposes (PRD 5.1). The model is untrusted:
a proposal only becomes a PENDING_APPROVAL row if it passes these deterministic checks."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field

from app.agent.schemas import ProposedAction
from app.security.protected import protected_reason
from app.security.validators import HOSTNAME_RE, parse_ip

MAX_ACTIONS = 5
_MIN_RISK = {"BLOCK_IP_CLOUDFLARE_WAF": "MEDIUM", "ISOLATE_DOCKER_CONTAINER": "MEDIUM"}
_RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "CRITICAL": 2}


@dataclass
class ScreenedProposals:
    accepted: list[ProposedAction] = field(default_factory=list)
    rejected: list[tuple[ProposedAction, str]] = field(default_factory=list)


def screen_proposals(
    proposals: list[ProposedAction],
    *,
    observed_ips: Collection[str],
    observed_hosts: Collection[str],
    session_ips: Collection[str] = (),
    extra_protected: Collection[str] = (),
) -> ScreenedProposals:
    """Accept only proposals whose target is real, unprotected, and present in this incident's
    telemetry (so injected text cannot nominate an arbitrary victim such as 8.8.8.8)."""
    result = ScreenedProposals()
    seen: set[tuple[str, str]] = set()
    ips = {_norm_ip(i) for i in observed_ips}
    hosts = set(observed_hosts)

    for p in proposals:
        reason = _reject_reason(p, ips, hosts, session_ips, extra_protected)
        key = (p.action_type, p.target.strip().lower())
        if reason is None and key in seen:
            reason = "duplicate proposal"
        if reason is None and len(result.accepted) >= MAX_ACTIONS:
            reason = "too many proposed actions"
        if reason is not None:
            result.rejected.append((p, reason))
            continue
        seen.add(key)
        floor = _MIN_RISK.get(p.action_type)
        risk = p.risk_level
        if floor and _RISK_ORDER[risk] < _RISK_ORDER[floor]:
            risk = floor  # type: ignore[assignment]
        result.accepted.append(p.model_copy(update={"target": p.target.strip(), "risk_level": risk}))
    return result


def _reject_reason(
    p: ProposedAction,
    ips: set[str],
    hosts: set[str],
    session_ips: Collection[str],
    extra_protected: Collection[str],
) -> str | None:
    target = p.target.strip()
    if p.action_type == "BLOCK_IP_CLOUDFLARE_WAF":
        why = protected_reason(target, session_ips=session_ips, extra_protected=extra_protected)
        if why is not None:
            return f"protected infrastructure: {why}"
        if _norm_ip(target) not in ips:
            return "IP does not appear in this incident's telemetry"
        return None
    if p.action_type == "ISOLATE_DOCKER_CONTAINER":
        if not HOSTNAME_RE.fullmatch(target):
            return "not a valid container name"
        if target not in hosts:
            return "container does not appear as a target in this incident's telemetry"
        return None
    if target.lower() != "soc":
        return "escalation target must be 'soc'"
    return None


def _norm_ip(value: str) -> str:
    try:
        return str(parse_ip(value))
    except ValueError:
        return value
