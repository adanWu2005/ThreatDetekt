import { useEffect, useRef, useState } from "react";
import { canAct, useMe } from "../auth/AuthProvider";
import { SeverityBadge, StatusBadge } from "../components/Badges";
import { AgentTrace } from "../components/AgentTrace";
import { ContainmentConsole } from "../components/ContainmentConsole";
import { DecisionPanel } from "../components/DecisionPanel";
import { KillChainGraph } from "../components/KillChainGraph";
import { LogViewer } from "../components/LogViewer";
import { api } from "../lib/api";
import { timeAgo } from "../lib/format";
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
        <a href="#/" className="link-action">← Back to the queue</a>
        <p role="alert" className="text-sev-critical">{incident.error}</p>
      </div>
    );
  }
  if (detail === null) return <div className="skeleton h-40" />;

  return (
    <div className="space-y-5">
      <header>
        <a href="#/" className="link-action">← Back to the queue</a>
        <h1 className="mt-1 text-2xl font-medium text-slate-100 [overflow-wrap:anywhere]">{detail.title}</h1>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <SeverityBadge severity={detail.severity} />
          <StatusBadge status={detail.status} />
          {mayAct && (
            <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
              {!confirmDelete ? (
                <button type="button" onClick={() => setConfirmDelete(true)}
                  className="btn hover:!border-sev-critical/70 hover:!text-sev-critical">
                  Delete incident
                </button>
              ) : (
                <>
                  <span className="text-sm text-sev-high">Delete this incident?</span>
                  <button type="button" onClick={() => void remove()} className="btn-danger">Delete</button>
                  <button type="button" onClick={() => setConfirmDelete(false)} className="btn">Cancel</button>
                </>
              )}
            </div>
          )}
        </div>
        <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-3 border-t border-white/[0.09] pt-4 sm:flex sm:flex-wrap sm:gap-x-10">
          <div className="min-w-0"><dt className="label">Indicator ({detail.ioc_type})</dt><dd className="mt-1 text-slate-200"><Mono>{detail.primary_ioc}</Mono></dd></div>
          <div className="min-w-0"><dt className="label">Target asset</dt><dd className="mt-1 text-slate-200"><Mono>{detail.target_asset}</Mono></dd></div>
          <div><dt className="label">Opened</dt><dd className="mt-1 text-sm text-slate-200">{timeAgo(detail.created_at)}</dd></div>
        </dl>
        {deleteError !== null && <p role="alert" className="mt-2 text-sm text-sev-critical"><Mono>{deleteError}</Mono></p>}
      </header>

      {/* In the page order the decision comes first (phones and tablets); on wide screens it moves to a
          right-hand column that stays in view while the evidence scrolls. */}
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="space-y-5 xl:sticky xl:top-5 xl:col-start-2 xl:row-start-1 xl:max-h-[calc(100vh-2.5rem)] xl:overflow-y-auto">
          <DecisionPanel incident={detail} actions={actions.data} mayAct={mayAct}
                         investigating={run.running || serverRunning} />
          <ContainmentConsole actions={actions.data} canAct={mayAct} onChanged={refreshAll} />
        </div>

        <div className="min-w-0 space-y-5 xl:col-start-1 xl:row-start-1">
          {detail.ai_executive_summary !== null && (
            <section className="card">
              <header className="card-header"><h2 className="card-title">AI assessment</h2></header>
              <div className="card-body">
                <SafeMarkdown text={detail.ai_executive_summary} className="text-base text-slate-200" />
                {detail.ai_root_cause_analysis && (
                  <>
                    <h3 className="mb-2 mt-5 text-sm font-medium text-slate-100">Root cause</h3>
                    <SafeMarkdown text={detail.ai_root_cause_analysis} className="text-sm text-slate-300" />
                  </>
                )}
                {detail.mitre_techniques.length > 0 && (
                  <div className="mt-5 flex flex-wrap gap-2">
                    {detail.mitre_techniques.map((t) => (
                      <a key={t.id} href={`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`}
                         target="_blank" rel="noopener noreferrer" className="btn-outline-accent !justify-start text-left">
                        <span className="font-mono text-xs">{t.id}</span>
                        <span>{t.name}</span>
                      </a>
                    ))}
                  </div>
                )}
              </div>
            </section>
          )}
          <AgentTrace traces={traces.data} run={run} canInvestigate={mayAct} hasReport={detail.ai_executive_summary !== null}
                      serverRunning={serverRunning} />
        </div>
      </div>

      {/* Full width: the graph needs the room to stay readable. */}
      <KillChainGraph incident={detail} logs={logs.data} actions={actions.data} />
      <LogViewer logs={logs.data} />
    </div>
  );
}
