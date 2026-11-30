import { timeAgo } from "../lib/format";
import { Mono } from "../lib/safe";
import type { DashboardStats } from "../lib/types";

export function OriginsTable({ origins }: { origins: DashboardStats["attacker_origins"] | undefined }) {
  return (
    <section className="card overflow-hidden">
      <header className="card-header">
        <h2 className="card-title">Attacker origins</h2>
        <p className="card-sub">Addresses behind incidents. Country comes from AbuseIPDB / Feodo when known.</p>
      </header>
      {origins === undefined || origins.length === 0 ? (
        <p className="card-body text-sm text-slate-400">No attacker addresses yet.</p>
      ) : (
        <ul>
          {origins.map((o) => (
            <li key={o.ip} className="flex items-start justify-between gap-4 border-b border-white/[0.07] px-4 py-3 last:border-b-0 sm:px-5">
              <div className="min-w-0">
                <Mono className="text-slate-200">{o.ip}</Mono>
                <p className="mt-0.5 text-xs text-slate-400">{o.country ?? "Country unknown"}</p>
              </div>
              <div className="shrink-0 text-right">
                <p className="text-sm tabular-nums text-slate-200">{o.events} {o.events === 1 ? "event" : "events"}</p>
                <p className="mt-0.5 text-xs text-slate-400">Seen {timeAgo(o.last_seen)}</p>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
