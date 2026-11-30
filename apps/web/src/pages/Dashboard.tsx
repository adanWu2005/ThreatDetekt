import { useMe } from "../auth/AuthProvider";
import { IncidentQueue } from "../components/IncidentQueue";
import { OriginsTable } from "../components/OriginsTable";
import { StatsBar } from "../components/StatsBar";
import { TelemetryPanel } from "../components/TelemetryPanel";
import { TriggerBar } from "../components/TriggerBar";
import { api } from "../lib/api";
import { usePolling } from "../lib/usePolling";

export function Dashboard() {
  const me = useMe();
  const stats = usePolling(() => api.stats(), 15000, "stats");
  const incidents = usePolling(() => api.incidents(), 5000, "incidents");
  return (
    <div className="space-y-5">
      <h1 className="text-2xl font-medium text-slate-100">Dashboard</h1>
      <StatsBar stats={stats.data} />
      {stats.error !== null && <p role="alert" className="text-sm text-sev-critical">{stats.error}</p>}
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <IncidentQueue incidents={incidents.data} error={incidents.error} />
        <div className="grid gap-5">
          {me.role === "SOC_ADMIN" && <TriggerBar />}
          <OriginsTable origins={stats.data?.attacker_origins} />
          <TelemetryPanel events={stats.data?.events_last_24h} />
        </div>
      </div>
    </div>
  );
}
