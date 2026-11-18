"""Tool definitions shown to the model and the structured investigation report it must return."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RiskLevel = Literal["LOW", "MEDIUM", "CRITICAL"]
ActionType = Literal["BLOCK_IP_CLOUDFLARE_WAF", "ISOLATE_DOCKER_CONTAINER", "DISPATCH_SOC_ESCALATION"]


def _tool(name: str, description: str, properties: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        },
    }


TOOLS: list[dict[str, Any]] = [
    _tool(
        "enrich_ip_intelligence",
        "Look up a PUBLIC attacker IP in AbuseIPDB (abuse confidence, reports), GreyNoise "
        "(benign scanner vs malicious), and Shodan InternetDB (open ports, CVEs). Private and "
        "reserved addresses are rejected.",
        {"ip": {"type": "string", "description": "Public IPv4/IPv6 address"}},
    ),
    _tool(
        "inspect_file_hash_or_url",
        "Check a SHA-256 hash, URL or domain against VirusTotal, abuse.ch ThreatFox and URLhaus. "
        "Returns engine detections and malware family.",
        {
            "indicator": {"type": "string", "description": "The SHA-256, URL or domain"},
            "type": {"type": "string", "enum": ["sha256", "url", "domain"]},
        },
    ),
    _tool(
        "lookup_cve_vulnerability",
        "Fetch CVSS score, CWE and affected software from NIST NVD and check whether the CVE is "
        "in CISA's Known Exploited Vulnerabilities catalog (active exploitation).",
        {"cve_id": {"type": "string", "description": "e.g. CVE-2021-44228"}},
    ),
    _tool(
        "search_mitre_attack_rag",
        "Semantic search over MITRE ATT&CK Enterprise techniques; returns technique IDs with "
        "official mitigations. Describe the adversary's technique or goal in ATT&CK-style words "
        "(for example 'exploit vulnerability in internet-facing web application for initial "
        "access' or 'brute force valid account passwords over SSH'). Do NOT paste raw payloads "
        "or log lines: they do not embed well.",
        {"query": {"type": "string", "description": "ATT&CK-style description of the technique"}},
    ),
    _tool(
        "query_related_host_logs",
        "Search this environment's stored security logs for other activity from the same IP or "
        "against the same host (reconnaissance, repeated attempts, lateral movement).",
        {
            "ip_or_host": {"type": "string"},
            "lookback_minutes": {"type": "integer", "description": "Window in minutes, 1-10080"},
        },
    ),
]

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)

REPORT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
        "is_false_positive": {"type": "boolean"},
        "confidence_score": {"type": "number", "description": "0.0 to 1.0"},
        "attack_classification": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Short snake_case labels, e.g. sql_injection, ssh_brute_force, "
            "malware_c2, prompt_injection_attempt",
        },
        "executive_summary": {"type": "string"},
        "root_cause_analysis": {"type": "string"},
        "mitre_technique_ids": {"type": "array", "items": {"type": "string"}},
        "proposed_actions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "action_type": {
                        "type": "string",
                        "enum": [
                            "BLOCK_IP_CLOUDFLARE_WAF",
                            "ISOLATE_DOCKER_CONTAINER",
                            "DISPATCH_SOC_ESCALATION",
                        ],
                    },
                    "target": {"type": "string", "description": "IP, container name, or 'soc'"},
                    "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "CRITICAL"]},
                    "rationale": {"type": "string"},
                },
                "required": ["action_type", "target", "risk_level", "rationale"],
                "additionalProperties": False,
            },
        },
    },
    "required": [
        "severity", "is_false_positive", "confidence_score", "attack_classification",
        "executive_summary", "root_cause_analysis", "mitre_technique_ids", "proposed_actions",
    ],
    "additionalProperties": False,
}


class ProposedAction(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_type: ActionType
    target: str = Field(max_length=253)
    risk_level: RiskLevel
    rationale: str = Field(max_length=2000)


class InvestigationReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity: Severity
    is_false_positive: bool
    confidence_score: float
    attack_classification: list[str] = Field(max_length=12)
    executive_summary: str = Field(max_length=6000)
    root_cause_analysis: str = Field(max_length=8000)
    mitre_technique_ids: list[str] = Field(max_length=12)
    proposed_actions: list[ProposedAction] = Field(max_length=8)

    @field_validator("confidence_score")
    @classmethod
    def _clamp(cls, v: float) -> float:
        return min(max(v, 0.0), 1.0)
