"""The five investigation tools (PRD 3.3). Every function validates its raw argument with
Pydantic FIRST, so a bad/malicious value raises ValidationError before any network or DB call."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Any

import asyncpg
import httpx

from app.config import Settings
from app.knowledge.embeddings import embed_texts
from app.knowledge.seeder import vector_literal
from app.osint.clients import OsintClients
from app.osint.infra import UpstreamError
from app.security.validators import (
    EnrichIPInput,
    InspectIndicatorInput,
    LookupCVEInput,
    MitreSearchInput,
    RelatedLogsInput,
    parse_ip,
)


class ToolExecutionError(RuntimeError):
    """The tool ran but every upstream source failed; message is safe to show the model."""


@dataclass
class ToolOutput:
    output: dict[str, Any]  # full result, persisted to incident_tool_traces
    llm_view: dict[str, Any]  # compact result shown to the model
    cached: bool  # True only if every upstream lookup was served from Redis
    headline: str  # one-line analyst-facing summary for the live trace UI


@dataclass
class ToolContext:
    settings: Settings
    pool: asyncpg.Pool[asyncpg.Record]
    http: httpx.AsyncClient
    clients: OsintClients


async def _settle(
    jobs: dict[str, Awaitable[tuple[Any, bool]]],
) -> tuple[dict[str, Any], dict[str, str], list[bool]]:
    """Run lookups in parallel; collect successes, per-source errors, and cache flags."""
    names = list(jobs)
    results = await asyncio.gather(*jobs.values(), return_exceptions=True)
    ok: dict[str, Any] = {}
    errors: dict[str, str] = {}
    flags: list[bool] = []
    for name, res in zip(names, results, strict=True):
        if isinstance(res, UpstreamError):
            errors[name] = str(res)
        elif isinstance(res, BaseException):
            errors[name] = f"{type(res).__name__}"  # no message: could echo upstream content
        else:
            ok[name], cached = res
            flags.append(cached)
    return ok, errors, flags


# ------------------------------------------------------------------------- 1. IP enrichment
async def enrich_ip_intelligence(ctx: ToolContext, ip: str) -> ToolOutput:
    ip = EnrichIPInput(ip=ip).ip
    c = ctx.clients
    ok, errors, flags = await _settle(
        {"abuseipdb": c.abuseipdb(ip), "greynoise": c.greynoise(ip), "shodan_internetdb": c.internetdb(ip)}
    )
    if not ok:
        raise ToolExecutionError(f"All intelligence sources failed for this IP: {errors}")

    abuse = ok.get("abuseipdb")
    grey = ok.get("greynoise")
    shodan = ok.get("shodan_internetdb")
    benign = bool(grey and (grey.get("riot") or grey.get("classification") == "benign"))

    view: dict[str, Any] = {"ip": ip, "unavailable_sources": errors}
    parts: list[str] = []
    if abuse is not None:
        view["abuseipdb"] = {
            k: abuse.get(k)
            for k in ("abuseConfidenceScore", "totalReports", "numDistinctUsers", "countryCode",
                      "isp", "usageType", "domain", "isTor", "isWhitelisted", "lastReportedAt")
        }
        parts.append(f"AbuseIPDB: {abuse.get('abuseConfidenceScore')}% confidence - "
                     f"{abuse.get('totalReports')} reports")
    if grey is not None:
        view["greynoise"] = {k: grey.get(k) for k in
                             ("seen", "noise", "riot", "classification", "name", "last_seen")}
        parts.append(f"GreyNoise: {grey.get('classification') or ('seen' if grey.get('seen') else 'not observed')}"
                     f"{' (benign service/scanner)' if benign else ''}")
    if shodan is not None:
        view["shodan_internetdb"] = {k: shodan.get(k) for k in
                                     ("seen", "ports", "cpes", "vulns", "hostnames", "tags")}
        ports = ", ".join(str(p) for p in shodan.get("ports", [])) or "none"
        parts.append(f"Shodan: ports {ports}; {len(shodan.get('vulns', []))} known CVEs")
    view["likely_benign_internet_scanner"] = benign

    return ToolOutput(
        output={"ip": ip, "sources": ok, "errors": errors, "likely_benign_internet_scanner": benign},
        llm_view=view,
        cached=all(flags),
        headline=" | ".join(parts) or "no source returned data",
    )


# ------------------------------------------------------------------------- 2. hash / URL / domain
def _summarize_vt(raw: dict[str, Any]) -> dict[str, Any]:
    if not raw.get("found"):
        return {"found": False}
    a = raw["attributes"]
    stats = a.get("last_analysis_stats", {})
    return {
        "found": True,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "total_engines": sum(v for v in stats.values() if isinstance(v, int)),
        "threat_label": (a.get("popular_threat_classification") or {}).get("suggested_threat_label"),
        "meaningful_name": a.get("meaningful_name"),
        "type_description": a.get("type_description"),
        "tags": (a.get("tags") or [])[:15],
        "reputation": a.get("reputation"),
        "first_submission_date": a.get("first_submission_date"),
        "last_analysis_date": a.get("last_analysis_date"),
        "categories": a.get("categories"),
    }


def _summarize_threatfox(raw: dict[str, Any]) -> dict[str, Any]:
    if not raw.get("found"):
        return {"found": False}
    return {
        "found": True,
        "matches": [
            {k: ioc.get(k) for k in ("ioc", "ioc_type", "threat_type", "malware_printable",
                                      "malware_alias", "confidence_level", "first_seen",
                                      "last_seen", "tags")}
            for ioc in raw.get("iocs", [])[:5]
        ],
    }


def _summarize_urlhaus(raw: dict[str, Any]) -> dict[str, Any]:
    if not raw.get("found"):
        return {"found": False}
    keep = ("url_status", "threat", "tags", "date_added", "host", "signature", "file_type",
            "firstseen", "lastseen", "urls_online", "url_count", "blacklists")
    summary: dict[str, Any] = {"found": True, **{k: raw[k] for k in keep if k in raw}}
    if isinstance(raw.get("urls"), list):
        summary["urls_sample"] = [
            {k: u.get(k) for k in ("url", "url_status", "threat", "date_added")}
            for u in raw["urls"][:5]
        ]
    return summary


async def inspect_file_hash_or_url(ctx: ToolContext, indicator: str, type: str) -> ToolOutput:  # noqa: A002
    checked = InspectIndicatorInput(indicator=indicator, type=type)
    kind, value = checked.type, checked.indicator
    c = ctx.clients
    ok, errors, flags = await _settle(
        {
            "virustotal": c.virustotal(kind, value),
            "threatfox": c.threatfox(kind, value),
            "urlhaus": c.urlhaus(kind, value),
        }
    )
    if not ok:
        raise ToolExecutionError(f"All intelligence sources failed for this indicator: {errors}")

    view: dict[str, Any] = {"indicator": value, "type": kind, "unavailable_sources": errors}
    parts: list[str] = []
    if "virustotal" in ok:
        vt = _summarize_vt(ok["virustotal"])
        view["virustotal"] = vt
        parts.append(
            f"VirusTotal: {vt['malicious']}/{vt['total_engines']} malicious"
            if vt["found"] else "VirusTotal: not found"
        )
    if "threatfox" in ok:
        tf = _summarize_threatfox(ok["threatfox"])
        view["threatfox"] = tf
        if tf["found"]:
            families = sorted({m["malware_printable"] for m in tf["matches"] if m.get("malware_printable")})
            parts.append(f"ThreatFox: {', '.join(families) or 'listed'}")
        else:
            parts.append("ThreatFox: not listed")
    if "urlhaus" in ok:
        uh = _summarize_urlhaus(ok["urlhaus"])
        view["urlhaus"] = uh
        parts.append("URLhaus: listed" if uh["found"] else "URLhaus: not listed")

    return ToolOutput(
        output={"indicator": value, "type": kind, "sources": ok, "errors": errors},
        llm_view=view,
        cached=all(flags),
        headline=" | ".join(parts),
    )


# ------------------------------------------------------------------------- 3. CVE
def _summarize_nvd(raw: dict[str, Any]) -> dict[str, Any]:
    if not raw.get("found"):
        return {"found": False}
    cve = raw["cve"]
    metrics = cve.get("metrics", {})
    cvss: dict[str, Any] | None = None
    for ver in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        if metrics.get(ver):
            data = metrics[ver][0]["cvssData"]
            cvss = {"version": data.get("version"), "base_score": data.get("baseScore"),
                    "severity": data.get("baseSeverity"), "vector": data.get("vectorString")}
            break
    description = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])})
    cpes: list[str] = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable") and len(cpes) < 8:
                    cpes.append(match["criteria"])
    return {
        "found": True, "id": cve.get("id"), "status": cve.get("vulnStatus"),
        "description": description[:1200], "cvss": cvss, "cwes": cwes,
        "published": cve.get("published"), "last_modified": cve.get("lastModified"),
        "affected_cpes_sample": cpes, "reference_count": len(cve.get("references", [])),
    }


async def lookup_cve_vulnerability(ctx: ToolContext, cve_id: str) -> ToolOutput:
    cve_id = LookupCVEInput(cve_id=cve_id).cve_id
    c = ctx.clients
    ok, errors, flags = await _settle({"nvd": c.nvd(cve_id), "cisa_kev": c.kev(cve_id)})
    if not ok:
        raise ToolExecutionError(f"NVD and CISA KEV both failed: {errors}")

    view: dict[str, Any] = {"cve_id": cve_id, "unavailable_sources": errors}
    parts: list[str] = []
    if "nvd" in ok:
        nvd = _summarize_nvd(ok["nvd"])
        view["nvd"] = nvd
        if nvd["found"] and nvd.get("cvss"):
            parts.append(f"NVD: CVSS {nvd['cvss']['base_score']} {nvd['cvss']['severity']}")
        else:
            parts.append("NVD: found" if nvd["found"] else "NVD: not found")
    if "cisa_kev" in ok:
        kev = ok["cisa_kev"]
        view["cisa_kev"] = (
            {"actively_exploited": True,
             **{k: kev.get(k) for k in ("dateAdded", "dueDate", "requiredAction",
                                          "knownRansomwareCampaignUse", "vulnerabilityName")}}
            if kev else {"actively_exploited": False}
        )
        parts.append("CISA KEV: ACTIVELY EXPLOITED" if kev else "CISA KEV: not listed")

    return ToolOutput(
        output={"cve_id": cve_id, "sources": ok, "errors": errors},
        llm_view=view,
        cached=all(flags),
        headline=" | ".join(parts),
    )


# ------------------------------------------------------------------------- 4. MITRE RAG
async def search_mitre_attack_rag(ctx: ToolContext, query: str) -> ToolOutput:
    query = MitreSearchInput(query=query).query
    s = ctx.settings
    [vector] = await embed_texts(
        ctx.http, s.require("openai_api_key"), [query],
        model=s.embedding_model, dimensions=s.embedding_dimensions,
    )
    # Parameterized call into the match_knowledge() SQL function (cosine distance <=>).
    rows = await ctx.pool.fetch(
        "SELECT id, category, name, tactic, description, mitigation, detection, url, similarity "
        "FROM match_knowledge($1::vector, $2, $3)",
        vector_literal(vector), 8, "MITRE_TECHNIQUE",  # KEV/CVE facts come from lookup_cve_vulnerability
    )
    matches = [
        {
            "id": r["id"], "category": r["category"], "name": r["name"], "tactic": r["tactic"],
            "similarity": round(float(r["similarity"]), 4), "url": r["url"],
            "description": r["description"][:350], "mitigation": r["mitigation"][:350],
            "detection": (r["detection"] or "")[:300] or None,
        }
        for r in rows
    ]
    top = ", ".join(f"{m['id']} {m['name']} ({m['similarity']:.2f})" for m in matches[:3])
    return ToolOutput(
        output={"query": query, "matches": matches},
        llm_view={"query": query, "matches": matches},
        cached=False,
        headline=f"MITRE RAG: {top or 'no matches'}",
    )


# ------------------------------------------------------------------------- 5. related logs
async def query_related_host_logs(
    ctx: ToolContext, ip_or_host: str, lookback_minutes: int = 60
) -> ToolOutput:
    checked = RelatedLogsInput(ip_or_host=ip_or_host, lookback_minutes=lookback_minutes)
    target, minutes = checked.ip_or_host, checked.lookback_minutes
    try:
        parse_ip(target)
        column = "source_ip = $1::inet"
    except ValueError:
        column = "target_host = $1"  # fixed SQL text; the value is always a bound parameter

    where = f"{column} AND observed_at >= now() - make_interval(mins => $2)"  # noqa: S608
    summary = await ctx.pool.fetchrow(
        "SELECT count(*) AS events, min(observed_at) AS first_seen, max(observed_at) AS last_seen, "  # noqa: S608
        "count(DISTINCT target_host) AS distinct_targets, count(DISTINCT source_ip) AS distinct_sources "
        f"FROM security_logs WHERE {where}",
        target, minutes,
    )
    by_type = await ctx.pool.fetch(
        f"SELECT source_type, count(*) AS n FROM security_logs WHERE {where} "  # noqa: S608
        "GROUP BY source_type ORDER BY n DESC",
        target, minutes,
    )
    recent = await ctx.pool.fetch(
        "SELECT source_type, host(source_ip) AS source_ip, target_host, http_method, request_uri, "  # noqa: S608
        f"cve_id, file_hash_sha256, observed_at FROM security_logs WHERE {where} "
        "ORDER BY observed_at DESC LIMIT 15",
        target, minutes,
    )
    assert summary is not None
    result = {
        "query": {"ip_or_host": target, "lookback_minutes": minutes},
        "events": summary["events"],
        "first_seen": summary["first_seen"].isoformat() if summary["first_seen"] else None,
        "last_seen": summary["last_seen"].isoformat() if summary["last_seen"] else None,
        "distinct_targets": summary["distinct_targets"],
        "distinct_sources": summary["distinct_sources"],
        "by_source_type": {r["source_type"]: r["n"] for r in by_type},
        "recent_events": [
            {**{k: r[k] for k in ("source_type", "source_ip", "target_host", "http_method",
                                   "request_uri", "cve_id", "file_hash_sha256")},
             "observed_at": r["observed_at"].isoformat()}
            for r in recent
        ],
    }
    return ToolOutput(
        output=result,
        llm_view=result,
        cached=False,
        headline=f"Related logs: {result['events']} events across "
                 f"{result['distinct_targets']} target host(s) in last {minutes} min",
    )
