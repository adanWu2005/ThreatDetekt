import { useEffect, useRef, useState } from "react";
import { canAct, useMe } from "../auth/AuthProvider";
import { SeverityBadge, StatusBadge } from "../components/Badges";
import { AgentTrace } from "../components/AgentTrace";
import { ContainmentConsole } from "../components/ContainmentConsole";
import { KillChainGraph } from "../components/KillChainGraph";
import { LogViewer } from "../components/LogViewer";
import { api } from "../lib/api";
import { formatPercent, timeAgo } from "../lib/format";
import { Mono, SafeMarkdown } from "../lib/safe";
import { usePolling } from "../lib/usePolling";
import { useInvestigation } from "../lib/useInvestigation";

export function IncidentView({ incidentId, autoInvestigate }: { incidentId: string; autoInvestigate: boolean }) {
  const me = useMe();
  const mayAct = canAct(me.role);
  const incident = usePolling(() => api.incident(incidentId), 4000, incidentId);
  const logs = usePolling(() => api.logs(incidentId), 8000, incidentId);
  const actions = usePolling(() => api.actions(incidentId), 4000, incidentId);

  const detail = incident.data;
  // An incident that is INVESTIGATING without a report yet is being investigated (possibly by the
  // server's automatic investigation of HIGH/CRITICAL incidents).
  const serverRunning = detail !== null && detail.status === "INVESTIGATING" && detail.ai_executive_summary === null;
  const traces = usePolling(() => api.traces(incidentId), 3000, incidentId);

  const refreshAll = () => {
    incident.refresh();
    traces.refresh();
    actions.refresh();
    logs.refresh();
  };
  const run = useInvestigation(incidentId, refreshAll);

  const autoStarted = useRef(false);
  useEffect(() => {
    if (autoInvestigate && mayAct && detail !== null && !autoStarted.current) {
      autoStarted.current = true;
      window.history.replaceState(null, "", `#/incident/${incidentId}`); // do not re-run on reload
      if (detail.ai_executive_summary === null && !serverRunning) run.start();
    }
  }, [autoInvestigate, mayAct, detail, serverRunning, incidentId, run]);

  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const remove = async () => {
    try {
      await api.deleteIncident(incidentId);
      window.location.hash = "#/";
    } catch (e) {
      setDeleteError(e instanceof Error ? e.message : String(e));
      setConfirmDelete(false);
    }
  };

  if (incident.error !== null && detail === null) {
    return (
      <div className="space-y-3">
        <a href="#/" className="link text-sm">← Back to the queue</a>
        <p role="alert" className="text-sev-critical">{incident.error}</p>
      </div>
    );
  }
  if (detail === null) return <div className="h-40 animate-pulse rounded-lg bg-ink-900" />;

  return (
    <div className="space-y-8">
      <a href="#/" className="link text-sm">← Back to the queue</a>

      <header className="card p-6">
        <div className="flex flex-wrap items-center gap-3">
          <SeverityBadge severity={detail.severity} />
          <StatusBadge status={detail.status} />
          <h1 className="min-w-0 flex-1 text-xl font-semibold text-slate-200">{detail.title}</h1>
          {mayAct && (
            <div className="flex items-center gap-2">
              {!confirmDelete ? (
                <button type="button" onClick={() => setConfirmDelete(true)}
                  className="btn hover:!border-sev-critical/60 hover:!text-sev-critical">
                  Delete incident
                </button>
              ) : (
                <>
                  <span className="text-xs text-accent-300">Delete this incident?</span>
                  <button type="button" onClick={() => void remove()} className="btn-danger">Delete</button>
                  <button type="button" onClick={() => setConfirmDelete(false)} className="btn">Cancel</button>
                </>
              )}
            </div>
          )}
        </div>
        <dl className="mt-6 grid grid-cols-2 gap-6 text-xs md:grid-cols-4">
          <div><dt className="text-slate-500">Indicator ({detail.ioc_type})</dt><dd><Mono>{detail.primary_ioc}</Mono></dd></div>
          <div><dt className="text-slate-500">Target asset</dt><dd><Mono>{detail.target_asset}</Mono></dd></div>
          <div><dt className="text-slate-500">Opened</dt><dd>{timeAgo(detail.created_at)}</dd></div>
          <div><dt className="text-slate-500">AI confidence</dt><dd>{detail.confidence_score === null ? "not assessed" : formatPercent(detail.confidence_score)}</dd></div>
        </dl>
        {deleteError !== null && <p role="alert" className="mt-2 text-xs text-sev-critical"><Mono>{deleteError}</Mono></p>}
      </header>

      {detail.ai_executive_summary !== null && (
        <section className="card p-6">
          <h2 className="card-title">AI assessment</h2>
          <SafeMarkdown text={detail.ai_executive_summary} className="mt-2 text-sm text-slate-200" />
          {detail.ai_root_cause_analysis && (
            <>
              <h3 className="mt-3 text-xs font-semibold uppercase tracking-wide text-slate-400">Root cause</h3>
              <SafeMarkdown text={detail.ai_root_cause_analysis} className="mt-1 text-sm text-slate-300" />
            </>
          )}
          {detail.mitre_techniques.length > 0 && (
            <div className="mt-4 flex flex-wrap gap-2">
              {detail.mitre_techniques.map((t) => (
                <a key={t.id} href={`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`}
                   target="_blank" rel="noopener noreferrer"
                   className="rounded-md bg-ink-700 px-2.5 py-1 text-[11px] text-accent-300 ring-1 ring-inset ring-accent-500/30 transition hover:bg-accent-500/10">
                  {t.id} · {t.name}
                </a>
              ))}
            </div>
          )}
        </section>
      )}

      <AgentTrace traces={traces.data} run={run} canInvestigate={mayAct} hasReport={detail.ai_executive_summary !== null}
                  serverRunning={serverRunning} />
      <KillChainGraph incident={detail} logs={logs.data} actions={actions.data} />
      <ContainmentConsole actions={actions.data} canAct={mayAct} onChanged={refreshAll} />
      <LogViewer logs={logs.data} />
    </div>
  );
}
