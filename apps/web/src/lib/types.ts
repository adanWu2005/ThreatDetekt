export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export const SEVERITIES: readonly Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export type IncidentStatus = "OPEN" | "INVESTIGATING" | "CONTAINED" | "FALSE_POSITIVE" | "CLOSED";
export type SocRole = "SOC_ADMIN" | "INCIDENT_RESPONDER" | "SECURITY_AUDITOR";
export type ActionStatus = "PENDING_APPROVAL" | "APPROVED_EXECUTED" | "FAILED" | "REJECTED" | "ROLLED_BACK";
export type ActionType = "BLOCK_IP_CLOUDFLARE_WAF" | "ISOLATE_DOCKER_CONTAINER" | "DISPATCH_SOC_ESCALATION";

export interface Me {
  user_id: string;
  email: string;
  role: SocRole;
}

export interface IncidentSummary {
  id: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  primary_ioc: string;
  ioc_type: string;
  target_asset: string;
  confidence_score: number | null;
  is_false_positive: boolean;
  created_at: string;
  updated_at: string;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

export interface IncidentDetail extends IncidentSummary {
  mitre_tactics: string[];
  mitre_techniques: MitreTechnique[];
  ai_executive_summary: string | null;
  ai_root_cause_analysis: string | null;
}

export interface SecurityLog {
  id: string;
  source_type: string;
  source_ip: string | null;
  target_host: string | null;
  http_method: string | null;
  request_uri: string | null;
  file_hash_sha256: string | null;
  cve_id: string | null;
  actor_user: string | null;
  raw_payload: Record<string, unknown>;
  detection: { rules?: string[]; severity?: string; summary?: string } | null;
  observed_at: string;
}

export interface ToolTrace {
  id: string;
  tool_name: string;
  tool_input: Record<string, unknown>;
  tool_output: Record<string, unknown>;
  latency_ms: number;
  cached: boolean;
  created_at: string;
}

export interface ResponseAction {
  id: string;
  incident_id: string;
  action_type: ActionType;
  action_parameters: Record<string, unknown>;
  rationale: string;
  status: ActionStatus;
  external_reference_id: string | null;
  failure_reason: string | null;
  approved_by: string | null;
  executed_at: string | null;
  created_at: string;
  rolled_back_at: string | null;
}

export interface AuditEntry {
  id: string;
  event: string;
  actor_email: string | null;
  detail: Record<string, unknown>;
  prev_hash: string | null;
  row_hash: string;
  created_at: string;
}

export interface AuditTrail {
  action_id: string;
  chain_valid: boolean;
  entries: AuditEntry[];
}

export interface DashboardStats {
  open_by_severity: Record<Severity, number>;
  by_status: Record<string, number>;
  total_incidents: number;
  mttd: { incidents: number; mean_seconds: number | null; median_seconds: number | null };
  false_positive: { assessed: number; auto_closed: number; rate: number | null };
  attacker_origins: { ip: string; events: number; incidents: number; last_seen: string; country: string | null }[];
  events_last_24h: Record<string, number>;
}

/** One frame of the agent's Server-Sent Events stream (backend `app/agent/loop.py`). */
export type AgentEvent =
  | { event: "started"; data: { incident_id: string; model: string; max_tool_calls: number } }
  | { event: "tool_call"; data: { tool: string; input: Record<string, unknown>; call: number } }
  | { event: "tool_result"; data: { tool: string; headline: string; latency_ms: number; cached: boolean; output: unknown } }
  | { event: "guardrail"; data: { rule: string; detail?: string; action_type?: string; target?: string } }
  | { event: "action_proposed"; data: { id: string; action_type: string; status: string } & Record<string, unknown> }
  | { event: "report"; data: AgentReport }
  | { event: "done"; data: { tool_calls: number; input_tokens: number; output_tokens: number } }
  | { event: "error"; data: { message: string } };

export interface AgentReport {
  severity: Severity;
  status: IncidentStatus;
  is_false_positive: boolean;
  confidence_score: number;
  attack_classification: string[];
  executive_summary: string;
  root_cause_analysis: string;
  mitre_techniques: MitreTechnique[];
}

export interface TriggerProbeResult {
  marker: string;
  request: string;
  honeypot_status: number;
  log_id: string;
  source_ip: string | null;
  rules: string[];
  incident_id: string | null;
  severity: Severity | null;
}

export interface TriggerFeedResult {
  incident_id: string;
  source: string;
  indicator: string;
  indicator_type: string;
  severity: Severity;
  title: string;
  feed_record_observed_at: string;
  local_events_linked: number;
}
