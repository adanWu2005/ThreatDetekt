import { Background, Controls, Handle, Position, ReactFlow, type NodeProps, type NodeTypes } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo } from "react";
import { buildKillChain, KIND_STYLE, type NodeKind } from "../lib/killchain";
import type { IncidentDetail, ResponseAction, SecurityLog } from "../lib/types";

interface KillData extends Record<string, unknown> {
  kind: NodeKind;
  label: string;
  detail?: string;
}

/** React renders the labels as escaped text: attacker-controlled strings cannot become markup. */
function KillNode({ data }: NodeProps) {
  const d = data as KillData;
  const style = KIND_STYLE[d.kind];
  return (
    <div className="w-[230px] rounded-lg bg-ink-800 px-3.5 py-2.5 shadow-card" style={{ border: `1px solid ${style.border}` }}>
      <Handle type="target" position={Position.Left} style={{ background: style.border }} />
      <div className="text-[9px] uppercase tracking-wide" style={{ color: style.border }}>{style.title}</div>
      <div className="break-all font-mono text-xs text-slate-100">{d.label}</div>
      {d.detail && <div className="mt-0.5 line-clamp-2 text-[10px] text-slate-400">{d.detail}</div>}
      <Handle type="source" position={Position.Right} style={{ background: style.border }} />
    </div>
  );
}

const nodeTypes: NodeTypes = { kill: KillNode };

export function KillChainGraph({
  incident, logs, actions,
}: { incident: IncidentDetail; logs: SecurityLog[] | null; actions: ResponseAction[] | null }) {
  const graph = useMemo(
    () => buildKillChain(incident, logs ?? [], actions ?? []),
    [incident, logs, actions],
  );
  return (
    <section className="card overflow-hidden">
      <header className="card-header">
        <h2 className="card-title">Attack kill chain</h2>
        <p className="text-[11px] text-slate-400">
          Attacker → event / vulnerability → target asset → MITRE ATT&amp;CK technique → containment action
        </p>
      </header>
      <div className="h-[420px]" data-testid="kill-chain">
        <ReactFlow
          // Remount when the evidence set changes so the viewport re-fits.
          key={`${graph.nodes.length}:${graph.edges.length}`}
          nodes={graph.nodes}
          edges={graph.edges}
          nodeTypes={nodeTypes}
          colorMode="dark"
          fitView
          fitViewOptions={{ padding: 0.15 }}
          nodesConnectable={false}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#2c2c2c" gap={22} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
    </section>
  );
}
