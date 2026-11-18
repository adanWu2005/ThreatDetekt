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
    <li className="px-6 py-5 even:bg-white/[0.02]">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="rounded-md bg-ink-700 px-2 py-0.5 text-slate-300">{SOURCE_LABELS[log.source_type] ?? log.source_type}</span>
        {log.source_ip && <Mono className="text-slate-300">{log.source_ip}</Mono>}
        {log.actor_user && <span className="text-slate-400">user{" "}<Mono>{log.actor_user}</Mono></span>}
        <span className="ml-auto text-[11px] text-slate-500">{timeAgo(log.observed_at)}</span>
      </div>
      {line && <CodeBlock text={line} className="mt-2" />}
      {(rules.length > 0 || log.cve_id || log.file_hash_sha256) && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {rules.map((r) => (
            <span key={r} className="rounded bg-sev-high/15 px-1.5 py-0.5 text-[11px] text-sev-high">{r.replace(/_/g, " ")}</span>
          ))}
          {log.cve_id && <span className="rounded bg-ink-700 px-1.5 py-0.5 text-[11px]"><Mono>{log.cve_id}</Mono></span>}
          {log.file_hash_sha256 && <span className="rounded bg-ink-700 px-1.5 py-0.5 text-[11px]"><Mono>{`${log.file_hash_sha256.slice(0, 16)}…`}</Mono></span>}
        </div>
      )}
      <button type="button" onClick={() => setOpen((o) => !o)} className="mt-2 text-[11px] link">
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
        <p className="text-[11px] text-slate-400">Raw log data from monitored systems, displayed as plain text.</p>
      </header>
      {logs === null && <div className="h-16 animate-pulse" />}
      {logs !== null && logs.length === 0 && <p className="px-6 py-6 text-sm text-slate-400">No telemetry rows are linked to this incident.</p>}
      {logs !== null && logs.length > 0 && <ul className="divide-y divide-white/[0.04]">{logs.map((l) => <LogRow key={l.id} log={l} />)}</ul>}
    </section>
  );
}
