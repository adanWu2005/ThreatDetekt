import type { ToolTrace } from "./types";

type Json = Record<string, unknown>;

const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

function dig(root: unknown, ...path: string[]): unknown {
  let cur: unknown = root;
  for (const key of path) {
    if (!isObj(cur)) return undefined;
    cur = cur[key];
  }
  return cur;
}

export const TOOL_LABELS: Record<string, string> = {
  enrich_ip_intelligence: "IP intelligence",
  inspect_file_hash_or_url: "Indicator reputation",
  lookup_cve_vulnerability: "CVE lookup",
  search_mitre_attack_rag: "MITRE ATT&CK search",
  query_related_host_logs: "Related host logs",
  guardrail_block: "Guardrail blocked a proposal",
};

/** One-line, human summary of a stored tool trace, built only from what the real tool returned. */
export function headlineFor(trace: Pick<ToolTrace, "tool_name" | "tool_output">): string {
  const out = trace.tool_output;
  if (isObj(out) && typeof out.error === "string") return `ERROR: ${out.error}`;
  if (trace.tool_name === "guardrail_block") {
    return typeof dig(out, "reason") === "string" ? String(dig(out, "reason")) : "proposal blocked";
  }
  if (trace.tool_name === "enrich_ip_intelligence") {
    const parts: string[] = [];
    const score = dig(out, "sources", "abuseipdb", "abuseConfidenceScore");
    const reports = dig(out, "sources", "abuseipdb", "totalReports");
    if (typeof score === "number") parts.push(`AbuseIPDB: ${score}% confidence - ${String(reports ?? "?")} reports`);
    const cls = dig(out, "sources", "greynoise", "classification");
    const seen = dig(out, "sources", "greynoise", "seen");
    if (dig(out, "sources", "greynoise") !== undefined) {
      parts.push(`GreyNoise: ${typeof cls === "string" ? cls : seen === true ? "seen" : "not observed"}`);
    }
    const ports = dig(out, "sources", "shodan_internetdb", "ports");
    if (Array.isArray(ports)) parts.push(`Shodan: ports ${ports.length ? ports.join(", ") : "none"}`);
    if (parts.length > 0) return parts.join(" | ");
  }
  const keys = isObj(out) ? Object.keys(out) : [];
  return keys.length ? `returned ${keys.slice(0, 4).join(", ")}${keys.length > 4 ? ", …" : ""}` : "no data";
}

export function inputSummary(input: Json): string {
  const entries = Object.entries(input).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`);
  const text = entries.join(" ");
  return text.length > 140 ? `${text.slice(0, 137)}…` : text;
}
