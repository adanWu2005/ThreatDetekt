import { formatDuration, formatPercent } from "../lib/format";
import { SEVERITIES, type DashboardStats } from "../lib/types";
import { SEVERITY_COLOR, sentence } from "./Badges";

/** One strip: open incidents lead, the two quality measures follow. */
export function StatsBar({ stats }: { stats: DashboardStats | null }) {
  if (stats === null) return <div className="skeleton h-28" />;
  return (
    <section aria-label="Summary" className="card grid grid-cols-2 md:grid-cols-4">
      <div className="col-span-2 border-b border-white/[0.09] p-4 sm:p-5 md:border-b-0 md:border-r">
        <h2 className="label" title="Excludes closed and false-positive incidents">Open incidents</h2>
        <dl className="mt-3 grid grid-cols-4 gap-2">
          {SEVERITIES.map((s) => (
            <div key={s} className="flex flex-col-reverse">
              <dt className="mt-1 text-xs text-slate-400">{sentence(s)}</dt>
              <dd className="text-3xl font-medium tabular-nums"
                  style={{ color: stats.open_by_severity[s] > 0 ? SEVERITY_COLOR[s] : "#9aa4b5" }}>
                {stats.open_by_severity[s]}
              </dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="border-r border-white/[0.09] p-4 sm:p-5"
           title="First real local event of an incident to the moment the incident was opened. Incidents opened from feed records have no local event and are excluded.">
        <h2 className="label">Mean time to detect</h2>
        <p className="mt-3 text-3xl font-medium tabular-nums text-slate-200">{formatDuration(stats.mttd.mean_seconds)}</p>
        <p className="mt-1 text-xs text-slate-400">
          Median {formatDuration(stats.mttd.median_seconds)} across {stats.mttd.incidents} incident(s)
        </p>
      </div>
      <div className="p-4 sm:p-5"
           title="Share of AI-assessed incidents closed as benign. A verdict counts only with GreyNoise benign/RIOT evidence.">
        <h2 className="label">False-positive auto-closure</h2>
        <p className="mt-3 text-3xl font-medium tabular-nums text-slate-200">{formatPercent(stats.false_positive.rate)}</p>
        <p className="mt-1 text-xs text-slate-400">
          {stats.false_positive.auto_closed} of {stats.false_positive.assessed} assessed
        </p>
      </div>
    </section>
  );
}
