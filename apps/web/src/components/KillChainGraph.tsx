import { Background, Controls, Handle, Position, ReactFlow, type NodeProps, type NodeTypes, type ReactFlowInstance } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { buildKillChain, KIND_STYLE, NODE_WIDTH, type GraphData, type NodeKind } from "../lib/killchain";
import type { IncidentDetail, ResponseAction, SecurityLog } from "../lib/types";

interface KillData extends Record<string, unknown> {
  kind: NodeKind;
  label: string;
  detail?: string;
}

/** Below this panel width the five-column graph would be unreadably small, so it becomes a list. */
const MIN_GRAPH_WIDTH = 900;

/** React renders the labels as escaped text: attacker-controlled strings cannot become markup. */
function KillCard({ data }: { data: KillData }) {
  const style = KIND_STYLE[data.kind];
  return (
    <>
      <div className="text-xs font-medium" style={{ color: style.border }}>{style.title}</div>
      <div className="mt-0.5 font-mono text-xs text-slate-100 [overflow-wrap:anywhere]">{data.label}</div>
      {data.detail && <div className="mt-1 line-clamp-2 text-xs text-slate-400">{data.detail}</div>}
    </>
  );
}

function KillNode({ data }: NodeProps) {
  const d = data as KillData;
  const style = KIND_STYLE[d.kind];
  return (
    <div className="rounded-lg bg-ink-800 px-3 py-2" style={{ width: NODE_WIDTH, border: `1px solid ${style.border}` }}>
      <Handle type="target" position={Position.Left} style={{ background: style.border }} />
      <KillCard data={d} />
      <Handle type="source" position={Position.Right} style={{ background: style.border }} />
    </div>
  );
}

const nodeTypes: NodeTypes = { kill: KillNode };

/** The same nodes, in chain order, for narrow screens. */
function KillList({ graph }: { graph: GraphData }) {
  const order = Object.keys(KIND_STYLE) as NodeKind[];
  const nodes = [...graph.nodes].sort(
    (a, b) => order.indexOf((a.data as KillData).kind) - order.indexOf((b.data as KillData).kind),
  );
  return (
    <ol className="card-body space-y-2">
      {nodes.map((n) => (
        <li key={n.id} className="rounded-lg border-l-2 bg-ink-800 px-3 py-2.5"
            style={{ borderColor: KIND_STYLE[(n.data as KillData).kind].border }}>
          <KillCard data={n.data as KillData} />
        </li>
      ))}
    </ol>
  );
}

export function KillChainGraph({
  incident, logs, actions,
}: { incident: IncidentDetail; logs: SecurityLog[] | null; actions: ResponseAction[] | null }) {
  const graph = useMemo(
    () => buildKillChain(incident, logs ?? [], actions ?? []),
    [incident, logs, actions],
  );
  const box = useRef<HTMLDivElement>(null);
  const flow = useRef<ReactFlowInstance | null>(null);
  const [width, setWidth] = useState(0);

  // React Flow only fits on first mount, so re-fit whenever the panel changes size.
  useEffect(() => {
    const el = box.current;
    if (el === null || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      setWidth(el.clientWidth);
      window.requestAnimationFrame(() => void flow.current?.fitView({ padding: 0.08 }));
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const onInit = useCallback((instance: ReactFlowInstance) => {
    flow.current = instance;
  }, []);

  return (
    <section className="card overflow-hidden">
      <header className="card-header">
        <h2 className="card-title">Attack kill chain</h2>
        <p className="card-sub">
          Attacker → event / vulnerability → target asset → MITRE ATT&amp;CK technique → containment action
        </p>
      </header>
      <div ref={box} data-testid="kill-chain">
        {width >= MIN_GRAPH_WIDTH ? (
          <div className="h-[360px]">
            <ReactFlow
              // Remount when the evidence set changes so the viewport re-fits.
              key={`${graph.nodes.length}:${graph.edges.length}`}
              onInit={onInit}
              nodes={graph.nodes}
              edges={graph.edges}
              nodeTypes={nodeTypes}
              colorMode="dark"
              fitView
              fitViewOptions={{ padding: 0.08 }}
              nodesConnectable={false}
              preventScrolling={false}
              zoomOnScroll={false}
              proOptions={{ hideAttribution: true }}
              style={{ background: "transparent" }}
            >
              <Background color="#222b3d" gap={22} />
              <Controls showInteractive={false} />
            </ReactFlow>
          </div>
        ) : (
          <KillList graph={graph} />
        )}
      </div>
    </section>
  );
}
