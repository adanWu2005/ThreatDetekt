import { describe, expect, it } from "vitest";
import { parseRoute } from "../App";
import { buildKillChain } from "./killchain";
import type { IncidentDetail, ResponseAction, SecurityLog } from "./types";

// Structural test of the graph builder: the inputs are shaped like API responses; the assertions
// are about the topology (attacker -> event -> target -> technique -> action), not about threat data.
const incident = (over: Partial<IncidentDetail> = {}): IncidentDetail => ({
  id: "i", title: "t", severity: "HIGH", status: "OPEN", primary_ioc: "ioc-1", ioc_type: "ip",
  target_asset: "asset-1", confidence_score: null, is_false_positive: false, created_at: "", updated_at: "",
  mitre_tactics: [], mitre_techniques: [], ai_executive_summary: null, ai_root_cause_analysis: null, ...over,
});
const log = (over: Partial<SecurityLog>): SecurityLog => ({
  id: "l", source_type: "nginx_honeypot", source_ip: "ioc-1", target_host: "asset-1", http_method: null, request_uri: null,
  file_hash_sha256: null, cve_id: null, actor_user: null, raw_payload: {}, detection: null, observed_at: "", ...over,
});
const action = (id: string): ResponseAction => ({
  id, incident_id: "i", action_type: "ISOLATE_DOCKER_CONTAINER", action_parameters: { container: "c1" },
  rationale: "r", status: "PENDING_APPROVAL", external_reference_id: null, failure_reason: null, approved_by: null,
  executed_at: null, created_at: "", rolled_back_at: null,
});

describe("kill-chain graph", () => {
  it("links attacker -> event -> target -> technique -> action", () => {
    const g = buildKillChain(
      incident({ mitre_techniques: [{ id: "T1190", name: "Exploit Public-Facing Application", tactic: "initial-access" }] }),
      [log({ detection: { rules: ["web_sqli_tautology"] } })],
      [action("a1")],
    );
    const ids = g.nodes.map((n) => n.id);
    expect(ids).toEqual(expect.arrayContaining(["a:ioc-1", "e:rule:web_sqli_tautology", "t", "m:T1190", "x:a1"]));
    const pairs = g.edges.map((e) => `${e.source}>${e.target}`);
    expect(pairs).toEqual(expect.arrayContaining([
      "a:ioc-1>e:rule:web_sqli_tautology", "e:rule:web_sqli_tautology>t", "t>m:T1190", "m:T1190>x:a1",
    ]));
  });

  it("connects the target straight to actions when no technique is known", () => {
    const g = buildKillChain(incident(), [log({ detection: { rules: ["r"] } })], [action("a1")]);
    expect(g.edges.map((e) => `${e.source}>${e.target}`)).toContain("t>x:a1");
  });

  it("uses the indicator itself as the attacker for non-IP incidents", () => {
    const g = buildKillChain(incident({ ioc_type: "domain", primary_ioc: "dom-1" }), [], []);
    expect(g.nodes.some((n) => n.id === "a:dom-1")).toBe(true);
  });
});

describe("routing", () => {
  it("accepts only well-formed incident ids", () => {
    expect(parseRoute("#/").name).toBe("dashboard");
    expect(parseRoute("#/incident/3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b?investigate=1"))
      .toMatchObject({ name: "incident", autoInvestigate: true });
    expect(parseRoute("#/incident/1;DROP TABLE incidents").name).toBe("invalid");
    expect(parseRoute("#/incident/../../etc/passwd").name).toBe("invalid");
  });
});
