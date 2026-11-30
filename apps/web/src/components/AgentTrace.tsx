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
    <li className="border-b border-white/[0.07] last:border-b-0">
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open}
              className="flex w-full gap-3 px-4 py-3.5 text-left transition-colors hover:bg-ink-800 sm:px-5">
        <span className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md font-mono text-xs tabular-nums ${
          blocked || isError ? "bg-sev-critical/15 text-sev-critical" : "bg-ink-700 text-slate-300"}`}>
          {index + 1}
        </span>
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-baseline gap-x-3">
            <span className="text-sm font-medium text-slate-100">{TOOL_LABELS[trace.tool_name] ?? trace.tool_name}</span>
            <span className="text-xs tabular-nums text-slate-400">
              {trace.latency_ms} ms{trace.cached ? " · cache hit" : ""}
            </span>
            <span className="ml-auto text-xs text-accent-300">{open ? "Hide details" : "Details"}</span>
          </span>
          <span className={`mt-1 block ${isError || blocked ? "text-sev-high" : "text-slate-300"}`}>
            <Mono>{headline}</Mono>
          </span>
          <span className="mt-0.5 block text-slate-400"><Mono>{inputSummary(trace.tool_input)}</Mono></span>
        </span>
      </button>
      {open && (
        <div className="space-y-2 px-4 pb-4 sm:px-5">
          <div>
            <div className="label mb-1">Input</div>
            <CodeBlock text={stringifyJson(trace.tool_input)} />
          </div>
          <div>
            <div className="label mb-1">Raw output</div>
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
  info: "text-slate-300", warn: "text-sev-high", error: "text-sev-critical", good: "text-ok",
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
          <p className="card-sub">Every real tool call the AI made, with its raw response.</p>
        </div>
        <button
          type="button"
          onClick={run.start}
          disabled={!canInvestigate || run.running || serverRunning}
          title={canInvestigate ? undefined : "Your account has view-only access"}
          className={hasReport ? "btn" : "btn-primary"}
        >
          {run.running || serverRunning ? "Investigating…" : hasReport ? "Re-investigate" : "Investigate with AI"}
        </button>
      </header>
      {lines.length > 0 && (
        <ul aria-live="polite" className="m-4 space-y-1.5 rounded-lg bg-ink-950 p-3 sm:m-5">
          {lines.map(({ d, i }) => (
            <li key={i} className={d ? TONE[d.tone] : ""}><Mono>{d?.text ?? ""}</Mono></li>
          ))}
        </ul>
      )}
      {run.error !== null && <p role="alert" className="px-4 pt-3 text-sm text-sev-critical sm:px-5">{run.error}</p>}
      {traces === null && <div className="h-16 animate-pulse" />}
      {traces !== null && traces.length === 0 && !run.running && (
        <p className="card-body text-sm text-slate-400">No tool calls yet. {canInvestigate ? "Start an investigation." : ""}</p>
      )}
      {traces !== null && traces.length > 0 && (
        <ol>{traces.map((t, i) => <TraceItem key={t.id} trace={t} index={i} />)}</ol>
      )}
    </section>
  );
}
