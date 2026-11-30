import { timeAgo } from "../lib/format";
import type { IncidentSummary } from "../lib/types";
import { Mono } from "../lib/safe";
import { SeverityBadge, StatusBadge } from "./Badges";

export function IncidentQueue({ incidents, error }: { incidents: IncidentSummary[] | null; error: string | null }) {
  return (
    <section className="card overflow-hidden">
      <header className="card-header flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="card-title">Incident queue</h2>
        <span className="text-xs text-slate-400">Sorted by severity · updates live</span>
      </header>
      {error !== null && <p role="alert" className="card-body text-sm text-sev-critical">{error}</p>}
      {incidents === null && error === null && <div className="h-24 animate-pulse" />}
      {incidents !== null && incidents.length === 0 && (
        <p className="card-body text-sm text-slate-400">
          No open incidents. New detections appear here automatically.
        </p>
      )}
      {incidents !== null && incidents.length > 0 && (
        <ul>
          {incidents.map((i) => (
            <li key={i.id} className="border-b border-white/[0.07] last:border-b-0">
              {/* The title always has its own full line, so it can never collapse to an ellipsis. */}
              <a href={`#/incident/${i.id}`} className="block px-4 py-4 transition-colors hover:bg-ink-800 sm:px-5">
                <span className="block text-base text-slate-100 [overflow-wrap:anywhere]">{i.title}</span>
                <span className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5">
                  <SeverityBadge severity={i.severity} />
                  <StatusBadge status={i.status} />
                  <Mono className="text-slate-300">{i.primary_ioc}</Mono>
                  <span className="text-xs text-slate-400 sm:ml-auto">Opened {timeAgo(i.created_at)}</span>
                </span>
              </a>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
