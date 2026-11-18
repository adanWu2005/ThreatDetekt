import { requireSupabase } from "./supabase";
import type {
  AgentEvent,
  AuditTrail,
  DashboardStats,
  IncidentDetail,
  IncidentSummary,
  Me,
  ResponseAction,
  SecurityLog,
  ToolTrace,
  TriggerFeedResult,
  TriggerProbeResult,
} from "./types";

const BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? ""; // "" = same origin (Vite proxy / reverse proxy)

export class ApiError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

async function authHeader(): Promise<Record<string, string>> {
  const { data } = await requireSupabase().auth.getSession(); // refreshes an expired token
  const token = data.session?.access_token;
  if (!token) throw new ApiError(401, "Not signed in");
  return { Authorization: `Bearer ${token}` };
}

async function errorFrom(res: Response): Promise<ApiError> {
  let message = `HTTP ${res.status}`;
  try {
    const body: unknown = await res.json();
    if (body && typeof body === "object" && "detail" in body) {
      const d = (body as { detail: unknown }).detail;
      message = typeof d === "string" ? d : JSON.stringify(d);
    }
  } catch {
    /* body was not JSON */
  }
  return new ApiError(res.status, message);
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method,
    signal,
    headers: { ...(await authHeader()), ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw await errorFrom(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const api = {
  me: () => request<Me>("GET", "/api/v1/me"),
  stats: () => request<DashboardStats>("GET", "/api/v1/dashboard/stats"),
  incidents: () => request<IncidentSummary[]>("GET", "/api/v1/incidents?limit=100"),
  incident: (id: string) => request<IncidentDetail>("GET", `/api/v1/incidents/${id}`),
  logs: (id: string) => request<SecurityLog[]>("GET", `/api/v1/incidents/${id}/logs`),
  traces: (id: string) => request<ToolTrace[]>("GET", `/api/v1/incidents/${id}/traces`),
  actions: (incidentId: string) => request<ResponseAction[]>("GET", `/api/v1/actions?incident_id=${incidentId}`),
  audit: (actionId: string) => request<AuditTrail>("GET", `/api/v1/actions/${actionId}/audit`),
  approve: (id: string) => request<ResponseAction>("POST", `/api/v1/actions/${id}/approve`),
  reject: (id: string, reason?: string) =>
    request<ResponseAction>("POST", `/api/v1/actions/${id}/reject`, reason ? { reason } : {}),
  rollback: (id: string) => request<ResponseAction>("POST", `/api/v1/actions/${id}/rollback`),
  deleteIncident: (id: string) => request<void>("DELETE", `/api/v1/incidents/${id}`),
  triggerSqli: () => request<TriggerProbeResult>("POST", "/api/v1/trigger/sqli-probe"),
  triggerFeed: (source: "threatfox" | "urlhaus" | "dshield" | "feodo") =>
    request<TriggerFeedResult>("POST", "/api/v1/trigger/feed-incident", { source }),
};

export interface DemoSession {
  email: string;
  password: string;
  expires_in_hours: number;
}

/** Ask the server for a temporary read-only demo login. Public endpoint: no bearer token is sent. */
export async function createDemoSession(turnstileToken: string | null): Promise<DemoSession> {
  const res = await fetch(`${BASE}/api/v1/demo/session`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(turnstileToken ? { turnstile_token: turnstileToken } : {}),
  });
  if (!res.ok) throw await errorFrom(res);
  return (await res.json()) as DemoSession;
}

/** Parse a Server-Sent Events body into typed frames. Exported for tests. */
export function parseSseChunk(buffer: string): { events: AgentEvent[]; rest: string } {
  const events: AgentEvent[] = [];
  const frames = buffer.split("\n\n");
  const rest = frames.pop() ?? "";
  for (const frame of frames) {
    let name = "";
    const data: string[] = [];
    for (const line of frame.split("\n")) {
      if (line.startsWith("event:")) name = line.slice(6).trim();
      else if (line.startsWith("data:")) data.push(line.slice(5).trimStart());
    }
    if (!name || data.length === 0) continue;
    try {
      events.push({ event: name, data: JSON.parse(data.join("\n")) } as AgentEvent);
    } catch {
      /* skip a frame that is not valid JSON rather than rendering it */
    }
  }
  return { events, rest };
}

/**
 * Start (or attach to nothing: the API refuses a second concurrent run) an AI investigation and
 * stream its steps. EventSource cannot send an Authorization header or POST, so fetch is used.
 */
export async function streamInvestigation(
  incidentId: string,
  onEvent: (e: AgentEvent) => void,
  signal: AbortSignal,
): Promise<void> {
  const res = await fetch(`${BASE}/api/v1/incidents/${incidentId}/investigate`, {
    method: "POST",
    headers: await authHeader(),
    signal,
  });
  if (!res.ok || !res.body) throw await errorFrom(res);
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += value;
    const parsed = parseSseChunk(buffer);
    buffer = parsed.rest;
    parsed.events.forEach(onEvent);
  }
}
