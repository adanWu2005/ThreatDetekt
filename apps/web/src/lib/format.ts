export function timeAgo(iso: string, now: number = Date.now()): string {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function formatDuration(seconds: number | null): string {
  if (seconds === null) return "—";
  if (seconds < 1) return "<1s";
  if (seconds < 90) return `${Math.round(seconds)}s`;
  if (seconds < 5400) return `${Math.round(seconds / 60)}m`;
  return `${(seconds / 3600).toFixed(1)}h`;
}

export function formatPercent(rate: number | null): string {
  return rate === null ? "—" : `${Math.round(rate * 100)}%`;
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}

export function stringifyJson(value: unknown): string {
  return JSON.stringify(value, null, 2) ?? "";
}

export const SOURCE_LABELS: Record<string, string> = {
  nginx_honeypot: "Nginx honeypot",
  auth_log: "auth.log",
  docker_event: "Docker event",
  dshield_live: "DShield",
  threatfox_live: "ThreatFox",
  urlhaus_live: "URLhaus",
  feodo_live: "Feodo Tracker",
  cisa_kev_live: "CISA KEV",
};
