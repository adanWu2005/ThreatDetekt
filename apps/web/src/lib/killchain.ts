import type { Edge, Node } from "@xyflow/react";
import type { IncidentDetail, ResponseAction, SecurityLog } from "./types";

export type NodeKind = "attacker" | "event" | "target" | "technique" | "action";

export const KIND_STYLE: Record<NodeKind, { border: string; title: string }> = {
  attacker: { border: "#F2545B", title: "Attacker" },
  event: { border: "#FFB84D", title: "Event / vulnerability" },
  target: { border: "#9AA5B1", title: "Target asset" },
  technique: { border: "#C9A27A", title: "MITRE ATT&CK" },
  action: { border: "#7FBF9A", title: "Containment" },
};

const COL = { attacker: 0, event: 290, target: 580, technique: 870, action: 1160 } as const;
const ROW = 76;
const MAX_EVENTS = 8;
const MAX_ATTACKERS = 6;

export interface GraphData {
  nodes: Node[];
  edges: Edge[];
}

function node(id: string, kind: NodeKind, label: string, detail: string | undefined, row: number, rows: number): Node {
  // Centre each column vertically around the same axis.
  const y = (row - (rows - 1) / 2) * ROW;
  return {
    id,
    type: "kill",
    position: { x: COL[kind], y },
    data: { kind, label, detail },
    draggable: true,
  };
}

const edge = (from: string, to: string): Edge => ({
  id: `${from}->${to}`, source: from, target: to, animated: false,
  style: { stroke: "#4a4a4a", strokeWidth: 1.5 },
});

function actionLabel(a: ResponseAction): { label: string; detail: string } {
  const p = a.action_parameters;
  const target = typeof p.ip === "string" ? p.ip : typeof p.container === "string" ? p.container : String(p.channel ?? "");
  return { label: a.action_type.replace(/_/g, " "), detail: `${a.status.replace(/_/g, " ")}${target ? ` · ${target}` : ""}` };
}

/**
 * Attacker -> event / vulnerability -> target asset -> MITRE technique -> containment action
 * (PRD 3.5), built only from the incident's stored evidence. Nothing is inferred or invented.
 */
export function buildKillChain(incident: IncidentDetail, logs: SecurityLog[], actions: ResponseAction[]): GraphData {
  const attackers = new Map<string, number>();
  if (incident.ioc_type === "ip") attackers.set(incident.primary_ioc, 0);
  for (const l of logs) if (l.source_ip) attackers.set(l.source_ip, (attackers.get(l.source_ip) ?? 0) + 1);
  if (attackers.size === 0) attackers.set(incident.primary_ioc, 0); // hash / domain indicator

  // Events: one node per distinct detection rule, per CVE, per feed listing.
  const events = new Map<string, string | undefined>();
  for (const l of logs) {
    const rules = l.detection?.rules ?? [];
    for (const r of rules) events.set(`rule:${r}`, r.replace(/_/g, " "));
    if (l.cve_id) events.set(`cve:${l.cve_id}`, l.cve_id);
    if (rules.length === 0 && (l.source_type.endsWith("_live"))) {
      events.set(`feed:${l.source_type}`, `${l.source_type.replace("_live", "")} listing`);
    }
  }
  if (events.size === 0) events.set("event:observed", "observed activity");

  const attackerIds = [...attackers.keys()].slice(0, MAX_ATTACKERS);
  const eventEntries = [...events.entries()].slice(0, MAX_EVENTS);
  const techniques = incident.mitre_techniques ?? [];
  const nodes: Node[] = [];
  const edges: Edge[] = [];

  attackerIds.forEach((a, i) => nodes.push(node(`a:${a}`, "attacker", a, undefined, i, attackerIds.length)));
  eventEntries.forEach(([id, label], i) => nodes.push(node(`e:${id}`, "event", label ?? id, undefined, i, eventEntries.length)));
  nodes.push(node("t", "target", incident.target_asset, undefined, 0, 1));
  techniques.forEach((t, i) => nodes.push(node(`m:${t.id}`, "technique", t.id, t.name, i, techniques.length)));
  actions.forEach((a, i) => {
    const { label, detail } = actionLabel(a);
    nodes.push(node(`x:${a.id}`, "action", label, detail, i, actions.length));
  });

  for (const a of attackerIds) for (const [id] of eventEntries) edges.push(edge(`a:${a}`, `e:${id}`));
  for (const [id] of eventEntries) edges.push(edge(`e:${id}`, "t"));
  for (const t of techniques) edges.push(edge("t", `m:${t.id}`));
  for (const a of actions) {
    if (techniques.length === 0) edges.push(edge("t", `x:${a.id}`));
    else for (const t of techniques) edges.push(edge(`m:${t.id}`, `x:${a.id}`));
  }
  return { nodes, edges };
}
