import { useMe } from "../auth/AuthProvider";
import { IncidentQueue } from "../components/IncidentQueue";
import { OriginsTable } from "../components/OriginsTable";
import { StatsBar } from "../components/StatsBar";
import { TriggerBar } from "../components/TriggerBar";
import { api } from "../lib/api";
import { usePolling } from "../lib/usePolling";

export function Dashboard() {
  const me = useMe();
  const stats = usePolling(() => api.stats(), 15000, "stats");
  const incidents = usePolling(() => api.incidents(), 5000, "incidents");
  return (
    <div className="space-y-8">
      <StatsBar stats={stats.data} />
      {stats.error !== null && <p role="alert" className="text-sm text-sev-critical">{stats.error}</p>}
      {me.role === "SOC_ADMIN" && <TriggerBar />}
      <div className="grid gap-8 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <IncidentQueue incidents={incidents.data} error={incidents.error} />
        <OriginsTable origins={stats.data?.attacker_origins} />
      </div>
    </div>
  );
}
