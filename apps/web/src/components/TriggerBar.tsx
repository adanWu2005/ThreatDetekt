import { useState } from "react";
import { api } from "../lib/api";
import { Mono } from "../lib/safe";

type Result = { kind: "ok" | "error"; text: string; incidentId?: string };

interface TriggerDef {
  key: string;
  label: string;
  hint: string;
  run: () => Promise<Result>;
}

const goto = (id: string, investigate: boolean) => {
  window.location.hash = `#/incident/${id}${investigate ? "?investigate=1" : ""}`;
};

const DEFS: TriggerDef[] = [
  {
    key: "sqli",
    label: "Run SQL injection probe",
    hint: "Sends a real SQL-injection request to the honeypot and follows it through detection, correlation and investigation.",
    run: async () => {
      const r = await api.triggerSqli();
      if (r.incident_id) {
        goto(r.incident_id, false);
        return { kind: "ok", text: `Honeypot answered ${r.honeypot_status}; rules: ${r.rules.join(", ") || "none"}.`, incidentId: r.incident_id };
      }
      return { kind: "ok", text: `Honeypot answered ${r.honeypot_status}; no incident (rules: ${r.rules.join(", ") || "none"}).` };
    },
  },
  {
    key: "threatfox",
    label: "Investigate malware indicator (ThreatFox)",
    hint: "Opens an incident from the newest live ThreatFox record and runs the AI investigation on it.",
    run: async () => feed(() => api.triggerFeed("threatfox")),
  },
  {
    key: "urlhaus",
    label: "Investigate malware URL (URLhaus)",
    hint: "Opens an incident from the newest live URLhaus record and runs the AI investigation on it.",
    run: async () => feed(() => api.triggerFeed("urlhaus")),
  },
  {
    key: "dshield",
    label: "Investigate attacker IP (DShield)",
    hint: "Opens an incident from the most-reported attack source in the live DShield feed and investigates it.",
    run: async () => feed(() => api.triggerFeed("dshield")),
  },
];

async function feed(call: () => ReturnType<typeof api.triggerFeed>): Promise<Result> {
  const r = await call();
  goto(r.incident_id, true);
  return { kind: "ok", text: `Opened ${r.severity} incident for ${r.indicator_type} ${r.indicator}.`, incidentId: r.incident_id };
}

/** Administrators only: the Dashboard does not render it for other roles, and the API refuses them too. */
export function TriggerBar() {
  const [running, setRunning] = useState<string | null>(null);
  const [result, setResult] = useState<Result | null>(null);

  const run = async (def: TriggerDef) => {
    setRunning(def.key);
    setResult(null);
    try {
      setResult(await def.run());
    } catch (e) {
      setResult({ kind: "error", text: e instanceof Error ? e.message : String(e) });
    } finally {
      setRunning(null);
    }
  };

  return (
    <section className="card">
      <header className="card-header">
        <h2 className="card-title">Quick actions</h2>
        <p className="card-sub">Each one runs on live data.</p>
      </header>
      <div className="card-body">
        <div className="flex flex-col gap-2">
          {DEFS.map((d) => (
            <button
              key={d.key}
              type="button"
              title={d.hint}
              disabled={running !== null}
              onClick={() => void run(d)}
              className="btn !justify-start text-left"
            >
              {running === d.key ? "Running…" : d.label}
            </button>
          ))}
        </div>
        {result !== null && (
          <p role={result.kind === "error" ? "alert" : "status"}
             className={`mt-3 text-sm ${result.kind === "error" ? "text-sev-critical" : "text-slate-300"}`}>
            <Mono>{result.text}</Mono>
          </p>
        )}
      </div>
    </section>
  );
}
