import type { ActionStatus, IncidentStatus, Severity, SocRole } from "../lib/types";

// Severity ladder: CRITICAL red, HIGH solid amber, MEDIUM amber outline on gray, LOW a dimmer amber outline.
// MEDIUM and LOW share the refined data-tag look (gray fill, amber text, thin amber border) and differ by brightness.
const SEVERITY_STYLE: Record<Severity, string> = {
  CRITICAL: "bg-sev-critical/15 text-sev-critical ring-sev-critical/40",
  HIGH: "bg-accent-gradient text-[#1c1206] ring-accent-300/40 font-bold",
  MEDIUM: "bg-ink-700/80 text-accent-300 ring-accent-500/60",
  LOW: "bg-ink-700/80 text-accent-300/70 ring-accent-500/30",
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  CRITICAL: "#F2545B",
  HIGH: "#FFB84D",
  MEDIUM: "#F08A24",
  LOW: "#A9772F",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-block rounded-md px-2.5 py-1 text-[11px] font-semibold tracking-wide ring-1 ring-inset ${SEVERITY_STYLE[severity]}`}>
      {severity}
    </span>
  );
}

// Status tags stay quiet: gray fill with a muted tint, so the amber severity tags remain the loudest element.
const STATUS_STYLE: Record<IncidentStatus | ActionStatus, string> = {
  OPEN: "text-accent-300 ring-accent-500/30",
  INVESTIGATING: "text-slate-200 ring-white/20",
  CONTAINED: "text-emerald-300/90 ring-emerald-400/25",
  FALSE_POSITIVE: "text-slate-300 ring-white/15",
  CLOSED: "text-slate-400 ring-white/10",
  PENDING_APPROVAL: "text-accent-300 ring-accent-500/30",
  APPROVED_EXECUTED: "text-emerald-300/90 ring-emerald-400/25",
  FAILED: "text-red-300 ring-red-400/30",
  REJECTED: "text-slate-300 ring-white/15",
  ROLLED_BACK: "text-slate-200 ring-white/20",
};

export function StatusBadge({ status }: { status: IncidentStatus | ActionStatus }) {
  return (
    <span className={`inline-block rounded-md bg-ink-700/60 px-2.5 py-1 text-[11px] font-medium ring-1 ring-inset ${STATUS_STYLE[status]}`}>
      {status.replace(/_/g, " ")}
    </span>
  );
}

export function RoleBadge({ role }: { role: SocRole }) {
  return (
    <span className="rounded-md bg-ink-700 px-2.5 py-1 text-[11px] font-medium text-slate-300 ring-1 ring-inset ring-white/10">
      {role.replace(/_/g, " ")}
    </span>
  );
}
