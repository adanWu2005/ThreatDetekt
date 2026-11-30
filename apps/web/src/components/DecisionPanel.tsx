import { nextStep } from "../lib/decision";
import { formatPercent } from "../lib/format";
import type { IncidentDetail, ResponseAction } from "../lib/types";
import { SeverityBadge } from "./Badges";

const TONE = {
  busy: "border-accent-400/50 bg-accent-400/10",
  decide: "border-accent-400/50 bg-accent-400/10",
  idle: "border-white/[0.12] bg-ink-800",
} as const;

/** The verdict at a glance and what happens next. Only stored fields: no summary is invented or cut short. */
export function DecisionPanel({
  incident, actions, investigating, mayAct,
}: {
  incident: IncidentDetail;
  actions: ResponseAction[] | null;
  investigating: boolean;
  mayAct: boolean;
}) {
  const hasReport = incident.ai_executive_summary !== null;
  const step = nextStep({ actions, hasReport, investigating, mayAct });
  return (
    <section className="card" aria-label="Verdict">
      <header className="card-header">
        <h2 className="card-title">Verdict</h2>
      </header>
      <div className="card-body space-y-4">
        <dl className="grid grid-cols-2 gap-4">
          <div>
            <dt className="label">Severity</dt>
            <dd className="mt-1.5"><SeverityBadge severity={incident.severity} /></dd>
          </div>
          <div>
            <dt className="label">AI confidence</dt>
            <dd className="mt-1 text-xl font-medium tabular-nums text-slate-100">
              {incident.confidence_score === null ? "Not assessed" : formatPercent(incident.confidence_score)}
            </dd>
          </div>
        </dl>
        {incident.is_false_positive && <p className="text-sm text-ok">The AI assessed this as a false positive.</p>}
        <p role="status" className={`rounded-lg border px-3 py-2.5 text-sm text-slate-100 ${TONE[step.tone]}`}>
          {step.text}
        </p>
      </div>
    </section>
  );
}
