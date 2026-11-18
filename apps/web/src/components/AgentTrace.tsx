import { useState } from "react";
import { headlineFor, inputSummary, TOOL_LABELS } from "../lib/trace";
import { CodeBlock, Mono } from "../lib/safe";
import { formatPercent, stringifyJson } from "../lib/format";
import type { AgentEvent, ToolTrace } from "../lib/types";
import type { InvestigationRun } from "../lib/useInvestigation";

function TraceItem({ trace, index }: { trace: ToolTrace; index: number }) {
  const [open, setOpen] = useState(false);
  const headline = headlineFor(trace);
  const isError = headline.startsWith("ERROR");
  const blocked = trace.tool_name === "guardrail_block";
  return (
    <li className="relative border-l border-white/10 pb-5 pl-5">
      <span className={`absolute -left-[5.5px] top-1.5 h-2.5 w-2.5 ring-4 ring-ink-900 rounded-full ${blocked || isError ? "bg-sev-critical" : "bg-accent-500"}`} />
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} className="w-full text-left">
        <div className="flex flex-wrap items-baseline gap-2">
          <span className="text-[11px] tabular-nums text-slate-500">#{index + 1}</span>
          <span className="text-sm font-medium">{TOOL_LABELS[trace.tool_name] ?? trace.tool_name}</span>
          <span className="text-[11px] text-slate-400">
            {trace.latency_ms} ms{trace.cached ? " · cache hit" : ""}
          </span>
        </div>
        <p className={`mt-0.5 text-xs ${isError || blocked ? "text-sev-high" : "text-slate-300"}`}>
          <Mono>{headline}</Mono>
        </p>
        <p className="mt-0.5 text-[11px] text-slate-500"><Mono>{inputSummary(trace.tool_input)}</Mono></p>
      </button>
      {open && (
        <div className="mt-2 space-y-2">
          <div>
            <div className="text-[10px] uppercase text-slate-500">Input</div>
            <CodeBlock text={stringifyJson(trace.tool_input)} />
          </div>
          <div>
            <div className="text-[10px] uppercase text-slate-500">Raw output</div>
            <CodeBlock text={stringifyJson(trace.tool_output)} className="max-h-72 overflow-y-auto" />
          </div>
        </div>
      )}
    </li>
  );
}

function describe(e: AgentEvent): { text: string; tone: "info" | "warn" | "error" | "good" } | null {
  switch (e.event) {
    case "started":
      return { text: `Investigation started (${e.data.model}, up to ${e.data.max_tool_calls} tool calls)`, tone: "info" };
    case "tool_call":
      return { text: `Calling ${TOOL_LABELS[e.data.tool] ?? e.data.tool}… ${inputSummary(e.data.input)}`, tone: "info" };
    case "tool_result":
      return null; // the persisted trace list shows the result
    case "guardrail":
      return { text: `Guardrail ${e.data.rule}: ${e.data.detail ?? e.data.target ?? ""}`, tone: "warn" };
    case "action_proposed":
      return { text: `Proposed ${e.data.action_type} (awaiting human approval)`, tone: "info" };
    case "report":
      return { text: `Report ready: ${e.data.severity}, confidence ${formatPercent(e.data.confidence_score)}`, tone: "good" };
    case "done":
      return { text: `Done: ${e.data.tool_calls} tool calls, ${e.data.input_tokens + e.data.output_tokens} tokens`, tone: "good" };
    case "error":
      return { text: e.data.message, tone: "error" };
  }
}

const TONE: Record<"info" | "warn" | "error" | "good", string> = {
  info: "text-slate-300", warn: "text-sev-high", error: "text-sev-critical", good: "text-emerald-300/90",
};

export function AgentTrace({
  traces, run, canInvestigate, hasReport, serverRunning,
}: {
  traces: ToolTrace[] | null;
  run: InvestigationRun;
  canInvestigate: boolean;
  hasReport: boolean;
  serverRunning: boolean;
}) {
  const lines = run.events.map((e, i) => ({ e, d: describe(e), i })).filter((x) => x.d !== null);
  return (
    <section className="card overflow-hidden">
      <header className="card-header flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="card-title">Agent reasoning trace</h2>
          <p className="text-[11px] text-slate-400">Every real tool call the AI made, with its raw response.</p>
        </div>
        <button
          type="button"
          onClick={run.start}
          disabled={!canInvestigate || run.running || serverRunning}
          title={canInvestigate ? undefined : "Your account has view-only access"}
          className="btn-primary"
        >
          {run.running || serverRunning ? "Investigating…" : hasReport ? "Re-investigate" : "Investigate with AI"}
        </button>
      </header>
      <div className="p-6">
        {lines.length > 0 && (
          <ul className="mb-5 space-y-1.5 rounded-lg bg-ink-950 p-3 text-xs">
            {lines.map(({ d, i }) => (
              <li key={i} className={d ? TONE[d.tone] : ""}><Mono>{d?.text ?? ""}</Mono></li>
            ))}
          </ul>
        )}
        {run.error !== null && <p role="alert" className="mb-3 text-sm text-sev-critical">{run.error}</p>}
        {traces === null && <div className="h-16 animate-pulse" />}
        {traces !== null && traces.length === 0 && !run.running && (
          <p className="text-sm text-slate-400">No tool calls yet. {canInvestigate ? "Start an investigation." : ""}</p>
        )}
        {traces !== null && traces.length > 0 && (
          <ol>{traces.map((t, i) => <TraceItem key={t.id} trace={t} index={i} />)}</ol>
        )}
      </div>
    </section>
  );
}
