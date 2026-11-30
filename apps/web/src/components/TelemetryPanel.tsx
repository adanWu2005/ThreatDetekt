import { SOURCE_LABELS } from "../lib/format";
import type { DashboardStats } from "../lib/types";

export function TelemetryPanel({ events }: { events: DashboardStats["events_last_24h"] | undefined }) {
  const rows = Object.entries(events ?? {}).sort((a, b) => b[1] - a[1]);
  return (
    <section className="card">
      <header className="card-header">
        <h2 className="card-title">Telemetry, last 24 hours</h2>
        <p className="card-sub">Events received from each source.</p>
      </header>
      {rows.length === 0 ? (
        <p className="card-body text-sm text-slate-400">{events === undefined ? "Loading…" : "No telemetry received yet."}</p>
      ) : (
        <dl className="card-body space-y-2.5 text-sm">
          {rows.slice(0, 5).map(([source, n]) => (
            <div key={source} className="flex justify-between gap-4">
              <dt className="text-slate-300">{SOURCE_LABELS[source] ?? source}</dt>
              <dd className="tabular-nums text-slate-200">{n.toLocaleString("en-US")}</dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}
