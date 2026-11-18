import { formatDuration, formatPercent, SOURCE_LABELS } from "../lib/format";
import { SEVERITIES, type DashboardStats } from "../lib/types";
import { SEVERITY_COLOR } from "./Badges";

function Card({ title, children, hint }: { title: string; children: React.ReactNode; hint?: string }) {
  return (
    <section className="card p-6" title={hint}>
      <h3 className="text-[11px] font-medium uppercase tracking-[0.14em] text-slate-400">{title}</h3>
      <div className="mt-3">{children}</div>
    </section>
  );
}

export function StatsBar({ stats }: { stats: DashboardStats | null }) {
  if (stats === null) return <div className="h-32 animate-pulse rounded-card bg-ink-900" />;
  const events = Object.entries(stats.events_last_24h).sort((a, b) => b[1] - a[1]);
  return (
    <div className="grid grid-cols-1 gap-6 md:grid-cols-2 xl:grid-cols-4">
      <Card title="Open incidents" hint="Excludes closed and false-positive incidents">
        <div className="flex gap-6">
          {SEVERITIES.map((s) => (
            <div key={s}>
              <div className="text-3xl font-semibold tabular-nums" style={{ color: SEVERITY_COLOR[s] }}>
                {stats.open_by_severity[s]}
              </div>
              <div className="mt-1 text-[10px] uppercase tracking-wider text-slate-400">{s}</div>
            </div>
          ))}
        </div>
      </Card>
      <Card
        title="Mean time to detect"
        hint="First real local event of an incident to the moment the incident was opened. Incidents opened from feed records have no local event and are excluded."
      >
        <div className="text-3xl font-semibold tabular-nums text-accent-400">{formatDuration(stats.mttd.mean_seconds)}</div>
        <div className="mt-1 text-[11px] text-slate-400">
          median {formatDuration(stats.mttd.median_seconds)} · {stats.mttd.incidents} incident(s)
        </div>
      </Card>
      <Card
        title="False-positive auto-closure"
        hint="Share of AI-assessed incidents closed as benign. A verdict counts only with GreyNoise benign/RIOT evidence."
      >
        <div className="text-3xl font-semibold tabular-nums text-accent-400">{formatPercent(stats.false_positive.rate)}</div>
        <div className="mt-1 text-[11px] text-slate-400">
          {stats.false_positive.auto_closed} of {stats.false_positive.assessed} assessed
        </div>
      </Card>
      <Card title="Telemetry, last 24 h">
        {events.length === 0 ? (
          <div className="text-sm text-slate-400">No telemetry received yet.</div>
        ) : (
          <ul className="space-y-1.5 text-xs">
            {events.slice(0, 5).map(([source, n]) => (
              <li key={source} className="flex justify-between">
                <span className="text-slate-300">{SOURCE_LABELS[source] ?? source}</span>
                <span className="tabular-nums text-slate-400">{n}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
