import { timeAgo } from "../lib/format";
import type { IncidentSummary } from "../lib/types";
import { Mono } from "../lib/safe";
import { SeverityBadge, StatusBadge } from "./Badges";

export function IncidentQueue({ incidents, error }: { incidents: IncidentSummary[] | null; error: string | null }) {
  return (
    <section className="card overflow-hidden">
      <header className="card-header flex items-center justify-between">
        <h2 className="card-title">Incident queue</h2>
        <span className="text-[11px] text-slate-400">Sorted by severity · updates live</span>
      </header>
      {error !== null && <p role="alert" className="px-6 py-4 text-sm text-sev-critical">{error}</p>}
      {incidents === null && error === null && <div className="h-24 animate-pulse" />}
      {incidents !== null && incidents.length === 0 && (
        <p className="px-6 py-8 text-sm text-slate-400">
          No open incidents. New detections appear here automatically.
        </p>
      )}
      {incidents !== null && incidents.length > 0 && (
        <ul>
          {incidents.map((i) => (
            <li key={i.id} className="border-b border-white/[0.04] last:border-b-0 even:bg-white/[0.02]">
              <a href={`#/incident/${i.id}`} className="flex flex-wrap items-center gap-4 px-6 py-4 transition hover:bg-accent-500/[0.06]">
                <SeverityBadge severity={i.severity} />
                <span className="min-w-0 flex-1 truncate text-sm text-slate-200">{i.title}</span>
                <Mono className="text-slate-400">{i.primary_ioc}</Mono>
                <StatusBadge status={i.status} />
                <span className="w-16 text-right text-[11px] text-slate-400">{timeAgo(i.created_at)}</span>
              </a>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
