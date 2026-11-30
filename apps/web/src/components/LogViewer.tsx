import { useState } from "react";
import { SOURCE_LABELS, stringifyJson, timeAgo } from "../lib/format";
import { CodeBlock, Mono } from "../lib/safe";
import type { SecurityLog } from "../lib/types";

/** Real telemetry rows. Every field is attacker-controlled, so all of it goes through React text nodes. */
function LogRow({ log }: { log: SecurityLog }) {
  const [open, setOpen] = useState(false);
  const rules = log.detection?.rules ?? [];
  const line = [log.http_method, log.request_uri].filter(Boolean).join(" ");
  return (
    <li className="border-b border-white/[0.07] px-4 py-3.5 last:border-b-0 sm:px-5">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
        <span className="font-medium text-slate-100">{SOURCE_LABELS[log.source_type] ?? log.source_type}</span>
        {log.source_ip && <Mono className="text-slate-300">{log.source_ip}</Mono>}
        {log.actor_user && <span className="text-slate-400">user{" "}<Mono>{log.actor_user}</Mono></span>}
        <span className="ml-auto text-xs text-slate-400">{timeAgo(log.observed_at)}</span>
      </div>
      {line && <CodeBlock text={line} className="mt-2" />}
      {(rules.length > 0 || log.cve_id || log.file_hash_sha256) && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {rules.map((r) => (
            <span key={r} className="rounded-md bg-sev-high/10 px-2 py-0.5 text-xs text-sev-high">{r.replace(/_/g, " ")}</span>
          ))}
          {log.cve_id && <span className="rounded-md bg-ink-700 px-2 py-0.5"><Mono>{log.cve_id}</Mono></span>}
          {log.file_hash_sha256 && <span className="rounded-md bg-ink-700 px-2 py-0.5"><Mono>{`${log.file_hash_sha256.slice(0, 16)}…`}</Mono></span>}
        </div>
      )}
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} className="link-action">
        {open ? "Hide" : "Show"} raw payload
      </button>
      {open && <CodeBlock text={stringifyJson({ raw_payload: log.raw_payload, detection: log.detection })} className="mt-1 max-h-72 overflow-y-auto" />}
    </li>
  );
}

export function LogViewer({ logs }: { logs: SecurityLog[] | null }) {
  return (
    <section className="card overflow-hidden">
      <header className="card-header">
        <h2 className="card-title">Evidence: raw telemetry</h2>
        <p className="card-sub">Raw log data from monitored systems, displayed as plain text.</p>
      </header>
      {logs === null && <div className="h-16 animate-pulse" />}
      {logs !== null && logs.length === 0 && <p className="card-body text-sm text-slate-400">No telemetry rows are linked to this incident.</p>}
      {logs !== null && logs.length > 0 && <ul>{logs.map((l) => <LogRow key={l.id} log={l} />)}</ul>}
    </section>
  );
}
