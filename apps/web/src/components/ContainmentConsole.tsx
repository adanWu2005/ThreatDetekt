import { useState } from "react";
import { api } from "../lib/api";
import { shortId, stringifyJson, timeAgo } from "../lib/format";
import { CodeBlock, Mono } from "../lib/safe";
import type { AuditTrail, ResponseAction } from "../lib/types";
import { usePolling } from "../lib/usePolling";
import { StatusBadge, sentence } from "./Badges";

const CONSEQUENCE: Record<string, string> = {
  BLOCK_IP_CLOUDFLARE_WAF: "Creates a real Cloudflare IP Access Rule blocking this address. Roll back removes it.",
  ISOLATE_DOCKER_CONTAINER: "Disconnects this container from its Docker networks. Roll back reconnects it.",
  DISPATCH_SOC_ESCALATION: "Sends the incident report by email / chat webhook. This cannot be undone.",
};

function targetOf(a: ResponseAction): string {
  const p = a.action_parameters;
  return String(p.ip ?? p.container ?? p.channel ?? "");
}

/** "BLOCK_IP_CLOUDFLARE_WAF" -> "Block IP Cloudflare WAF" */
function actionName(type: string): string {
  return sentence(type).replace(/\bip\b/, "IP").replace("cloudflare", "Cloudflare").replace(/\bwaf\b/, "WAF")
    .replace("docker", "Docker").replace(/\bsoc\b/, "SOC");
}

function AuditPanel({ actionId }: { actionId: string }) {
  const { data: trail, error } = usePolling<AuditTrail>(() => api.audit(actionId), null, actionId);
  if (error) return <p role="alert" className="text-sm text-sev-critical">{error}</p>;
  if (trail === null) return <p className="text-sm text-slate-400">Loading audit trail…</p>;
  return (
    <div className="space-y-2">
      <p className={`text-sm ${trail.chain_valid ? "text-ok" : "text-sev-critical"}`}>
        {trail.chain_valid ? "Hash chain verified: no entry has been altered." : "HASH CHAIN BROKEN: audit entries were altered."}
      </p>
      <ol className="space-y-2 text-xs">
        {trail.entries.map((e) => (
          <li key={e.id} className="rounded-lg bg-ink-950 p-3">
            <div className="flex flex-wrap gap-x-3 gap-y-1">
              <span className="font-medium text-slate-100">{e.event}</span>
              <span className="text-slate-300 [overflow-wrap:anywhere]">{e.actor_email ?? "system / AI agent"}</span>
              <span className="text-slate-400">{timeAgo(e.created_at)}</span>
              <span className="font-mono text-slate-400" title={e.row_hash}>#{e.row_hash.slice(0, 12)}</span>
            </div>
            <CodeBlock text={stringifyJson(e.detail)} className="mt-2" />
          </li>
        ))}
      </ol>
    </div>
  );
}

function ActionCard({ action, canAct, onChanged }: { action: ResponseAction; canAct: boolean; onChanged: () => void }) {
  const [busy, setBusy] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<"approve" | "reject" | "rollback" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showAudit, setShowAudit] = useState(false);

  const run = async (kind: "approve" | "reject" | "rollback") => {
    setBusy(kind);
    setError(null);
    try {
      if (kind === "approve") await api.approve(action.id);
      else if (kind === "reject") await api.reject(action.id);
      else await api.rollback(action.id);
      setConfirming(null);
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  };

  const pending = action.status === "PENDING_APPROVAL";
  const rollbackable = action.status === "APPROVED_EXECUTED" && action.action_type !== "DISPATCH_SOC_ESCALATION";

  return (
    <li className="border-b border-white/[0.09] px-4 py-4 last:border-b-0 sm:px-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-medium text-slate-100">{actionName(action.action_type)}</h3>
        <StatusBadge status={action.status} />
      </div>
      <p className="mt-1 text-slate-300"><Mono>{targetOf(action)}</Mono></p>

      {/* Decision buttons sit above the long text so they stay in view. */}
      {canAct && (pending || rollbackable) && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {confirming === null && pending && (
            <>
              <button type="button" onClick={() => setConfirming("approve")} className="btn-primary flex-1">
                Approve &amp; Execute
              </button>
              <button type="button" onClick={() => setConfirming("reject")} className="btn">
                Reject
              </button>
            </>
          )}
          {confirming === null && rollbackable && (
            <button type="button" onClick={() => setConfirming("rollback")} className="btn-outline-accent">
              Roll back
            </button>
          )}
          {confirming !== null && (
            <>
              <span className="w-full text-sm text-sev-high">
                {confirming === "approve" ? "Execute this action for real?" : confirming === "reject" ? "Reject this proposal?" : "Undo this action?"}
              </span>
              <button type="button" disabled={busy !== null} onClick={() => void run(confirming)} className="btn-primary flex-1">
                {busy ? "Working…" : "Confirm"}
              </button>
              <button type="button" disabled={busy !== null} onClick={() => setConfirming(null)} className="btn">
                Cancel
              </button>
            </>
          )}
        </div>
      )}
      {!canAct && pending && <p className="mt-2 text-sm text-slate-400">Awaiting an analyst with approval rights. Your role is read-only.</p>}
      {error !== null && <p role="alert" className="mt-2 text-sm text-sev-critical"><Mono>{error}</Mono></p>}

      <p className="mt-3 text-xs text-slate-400">{CONSEQUENCE[action.action_type] ?? ""}</p>
      <p className="mt-3 label">Why the AI proposed it</p>
      <p className="mt-1 text-sm text-slate-300 [overflow-wrap:anywhere]">{action.rationale}</p>
      {action.external_reference_id && (
        <p className="mt-2 text-xs text-slate-400">External reference (for rollback): <Mono>{action.external_reference_id}</Mono></p>
      )}
      {action.failure_reason && <p className="mt-2 text-sm text-sev-high"><Mono>{action.failure_reason}</Mono></p>}
      <p className="mt-2 text-xs text-slate-400">Proposed {timeAgo(action.created_at)} · {shortId(action.id)}</p>

      <button type="button" onClick={() => setShowAudit((s) => !s)} aria-expanded={showAudit} className="link-action">
        {showAudit ? "Hide" : "Show"} audit trail
      </button>
      {showAudit && <div className="mt-1"><AuditPanel actionId={action.id} /></div>}
    </li>
  );
}

export function ContainmentConsole({
  actions, canAct, onChanged,
}: { actions: ResponseAction[] | null; canAct: boolean; onChanged: () => void }) {
  return (
    <section className="card overflow-hidden">
      <header className="card-header">
        <h2 className="card-title">Containment console</h2>
        <p className="card-sub">
          The AI can only propose. Nothing runs until an authorised analyst approves, and every step is audited.
        </p>
      </header>
      {actions === null && <div className="h-16 animate-pulse" />}
      {actions !== null && actions.length === 0 && <p className="card-body text-sm text-slate-400">No response actions proposed for this incident.</p>}
      {actions !== null && actions.length > 0 && (
        <ul>
          {actions.map((a) => <ActionCard key={a.id} action={a} canAct={canAct} onChanged={onChanged} />)}
        </ul>
      )}
    </section>
  );
}
