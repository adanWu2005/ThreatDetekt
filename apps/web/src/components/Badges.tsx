import type { ActionStatus, IncidentStatus, Severity, SocRole } from "../lib/types";

// Severity owns the warm colours; every badge also spells the level out, so colour is never the only cue.
const SEVERITY_STYLE: Record<Severity, string> = {
  CRITICAL: "bg-sev-critical/15 text-sev-critical ring-sev-critical/50",
  HIGH: "bg-sev-high/15 text-sev-high ring-sev-high/45",
  MEDIUM: "bg-sev-medium/10 text-sev-medium ring-sev-medium/35",
  LOW: "bg-sev-low/10 text-sev-low ring-sev-low/30",
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  CRITICAL: "#ff7078",
  HIGH: "#ff9f43",
  MEDIUM: "#f2cc4e",
  LOW: "#aeb9cc",
};

/** "PENDING_APPROVAL" -> "Pending approval" */
export function sentence(value: string): string {
  const words = value.replace(/_/g, " ").toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${SEVERITY_STYLE[severity]}`}>
      {sentence(severity)}
    </span>
  );
}

const STATUS_DOT: Record<IncidentStatus | ActionStatus, string> = {
  OPEN: "bg-accent-400",
  INVESTIGATING: "bg-accent-400",
  CONTAINED: "bg-ok",
  FALSE_POSITIVE: "bg-slate-400",
  CLOSED: "bg-slate-400",
  PENDING_APPROVAL: "bg-accent-400",
  APPROVED_EXECUTED: "bg-ok",
  FAILED: "bg-sev-critical",
  REJECTED: "bg-slate-400",
  ROLLED_BACK: "bg-slate-300",
};

export function StatusBadge({ status }: { status: IncidentStatus | ActionStatus }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-slate-300">
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${STATUS_DOT[status]}`} />
      {sentence(status)}
    </span>
  );
}

export function RoleBadge({ role }: { role: SocRole }) {
  return (
    <span className="inline-block rounded-md bg-ink-800 px-2 py-0.5 text-xs text-slate-300 ring-1 ring-inset ring-white/10">
      {sentence(role).replace("Soc ", "SOC ")}
    </span>
  );
}
