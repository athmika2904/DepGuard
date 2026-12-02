
import React, {
  memo,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

import ReactFlow, {
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  Handle,
  Position,
  MarkerType,
  type Node,
  type Edge,
  type NodeProps,
  type ReactFlowInstance,
} from "reactflow";

import ELK from "elkjs/lib/elk.bundled.js";
import {
  Search,
  ShieldAlert,
  ShieldCheck,
  Package,
  Layers3,
  X,
  GitBranch,
  Activity,
} from "lucide-react";

import "reactflow/dist/style.css";

import { ScanResultContext } from "../App";
import EmptyState from "../components/EmptyState";

import type { ScanResult } from "../types";

type GraphNode = NonNullable<ScanResult["graph"]>["nodes"][number];

type CustomNodeData = {
  title: string;
  version: string;
  kind: string;
  vulnerable: boolean;
  findingCount: number;
  isRoot: boolean;
  direct: boolean;
  dimmed: boolean;
};

const elk = new ELK();

const NODE_WIDTH = 224;
const NODE_HEIGHT = 112;

/* --------------------------------
   CUSTOM DEPENDENCY NODE
--------------------------------- */

const DependencyNode = memo(
  ({ data, selected }: NodeProps<CustomNodeData>) => {
    const {
      title,
      version,
      kind,
      vulnerable,
      findingCount,
      isRoot,
      direct,
      dimmed,
    } = data;

    const borderColor = isRoot
      ? "#22d3ee"
      : vulnerable
        ? "#fb5252"
        : direct
          ? "#a78bfa"
          : "#64748b";

    const glow = isRoot
      ? "0 0 45px rgba(34,211,238,0.38), inset 0 0 20px rgba(34,211,238,0.08)"
      : vulnerable
        ? "0 0 32px rgba(244,63,94,0.32)"
        : selected
          ? "0 0 20px rgba(96,165,250,0.25)"
          : "0 5px 20px rgba(0,0,0,0.25)";

    return (
      <div
        className="relative transition-all duration-300"
        style={{
          width: NODE_WIDTH,
          minHeight: NODE_HEIGHT,
          opacity: dimmed ? 0.18 : 1,
          transform: selected ? "scale(1.04)" : "scale(1)",
          borderRadius: isRoot ? 28 : 16,
          background: isRoot
            ? "linear-gradient(135deg,#103c50,#10283d)"
            : vulnerable
              ? "linear-gradient(135deg,#541d2a,#271b2a)"
              : direct
                ? "linear-gradient(135deg,#30234f,#131c35)"
                : "linear-gradient(135deg,#202e42,#101827)",
          border: `1px solid ${borderColor}`,
          borderTop: `3px solid ${borderColor}`,
          boxShadow: glow,
          padding: 12,
        }}
      >
        <Handle
          type="target"
          position={Position.Left}
          style={{
            background: borderColor,
            width: 9,
            height: 9,
            border: "2px solid #0b1220",
          }}
        />

        <div className="flex items-start gap-3">
          <div
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
            style={{
              background: `${borderColor}22`,
              color: borderColor,
            }}
          >
            {isRoot ? (
              <ShieldCheck size={19} />
            ) : vulnerable ? (
              <ShieldAlert size={19} />
            ) : direct ? (
              <Package size={19} />
            ) : (
              <Layers3 size={19} />
            )}
          </div>

          <div className="min-w-0 flex-1">
            <div className="truncate text-sm font-bold text-white">
              {title}
            </div>

            <div className="mt-1 text-xs text-slate-400">
              {version}
            </div>
          </div>

          {vulnerable && (
            <span className="h-2 w-2 shrink-0 rounded-full bg-red-400 shadow-[0_0_10px_#ef4444]" />
          )}
        </div>

        <div className="mt-3 flex items-center justify-between">
          <span
            className="rounded-md px-2 py-1 text-[10px] font-semibold uppercase tracking-wider"
            style={{
              background: `${borderColor}20`,
              color: borderColor,
            }}
          >
            {kind}
          </span>

          {vulnerable && (
            <span className="text-[10px] font-bold text-red-300">
              {findingCount} finding{findingCount === 1 ? "" : "s"}
            </span>
          )}
        </div>

        <Handle
          type="source"
          position={Position.Right}
          style={{
            background: borderColor,
            width: 9,
            height: 9,
            border: "2px solid #0b1220",
          }}
        />
      </div>
    );
  }
);

DependencyNode.displayName = "DependencyNode";

const nodeTypes = {
  dependency: DependencyNode,
};

/* --------------------------------
   MAIN GRAPH
--------------------------------- */

const DependencyGraph: React.FC = () => {
  const { result } = useContext(ScanResultContext);

  const [nodes, setNodes] = useState<Node<CustomNodeData>[]>([]);
  const [edges, setEdges] = useState<Edge[]>([]);
  const [search, setSearch] = useState("");
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [loading, setLoading] = useState(false);

  const graph = result?.graph;

  const [mode, setMode] = useState("all");
  const [layoutMode, setLayoutMode] = useState("orbit");
  const [flow, setFlow] = useState<ReactFlowInstance | null>(null);
  const [layoutError, setLayoutError] = useState(false);
  const vulnerablePackages = useMemo(() => new Map(Object.entries(result?.vulnerabilities ?? {}).filter(([,v]) => v.length).map(([id,v]) => [id,v.length])), [result]);
  const selectedFindings = selectedNode ? result?.vulnerabilities[selectedNode.id] ?? [] : [];
  const pathMap = useMemo(() => {
    const ids = new Set<string>(); const links = new Set<string>();
    for (const [id, findings] of Object.entries(result?.vulnerabilities ?? {})) {
      if (!findings.length) continue;
      if (selectedNode && vulnerablePackages.has(selectedNode.id) && selectedNode.id !== id) continue;
      ids.add(id);
      for (const v of findings) for (const path of v.dependency_paths ?? []) {
        path.forEach((node,i) => { ids.add(node); if(i) links.add(JSON.stringify([path[i-1],node])); });
      }
    }
    return {ids,links};
  }, [result,selectedNode,vulnerablePackages]);
  useEffect(() => { setSelectedNode(null); setSearch(""); }, [graph]);

  /* --------------------------------
     ELK AUTOMATIC LAYOUT
  --------------------------------- */

  useEffect(() => {
    let cancelled = false;

    const generateGraph = async () => {
      if (!graph || graph.nodes.length === 0) {
        setNodes([]);
        setEdges([]);
        return;
      }

      setLoading(true);
      setLayoutError(false);
      setNodes([]); setEdges([]);

      try {
        const layoutInput = {
          id: "depguard",
          layoutOptions: {
            "elk.algorithm": "layered",
            "elk.direction": "RIGHT",
            "elk.edgeRouting": "ORTHOGONAL",
            "elk.spacing.nodeNode": "65",
            "elk.layered.spacing.nodeNodeBetweenLayers": "145",
            "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX",
            "elk.layered.crossingMinimization.strategy": "LAYER_SWEEP",
            "elk.padding": "[top=55,left=55,bottom=55,right=55]",
          },
          children: graph.nodes.map((node) => ({
            id: node.id,
            width: NODE_WIDTH,
            height: NODE_HEIGHT,
          })),
          edges: graph.edges.map((edge, index) => ({
            id: `edge-${index}`,
            sources: [edge.source],
            targets: [edge.target],
          })),
        };

        const layout = layoutMode === "tree" ? await elk.layout(layoutInput) : null;

        if (cancelled) return;

        const positions = new Map(
          (layout?.children ?? []).map((node) => [
            node.id,
            {
              x: node.x ?? 0,
              y: node.y ?? 0,
            },
          ])
        );

        if (layoutMode === "orbit") {
          const rings = new Map<number, GraphNode[]>();
          for (const node of graph.nodes) {
            if (node.id === "<root>") { positions.set(node.id, {x:-NODE_WIDTH/2,y:-NODE_HEIGHT/2}); continue; }
            const depth = Math.max(1, Number.isFinite(node.depth) ? node.depth! : 1);
            const ring = rings.get(depth) ?? []; ring.push(node); rings.set(depth, ring);
          }
          let radius = 0;
          for (const [, ring] of [...rings].sort((a,b)=>a[0]-b[0])) {
            ring.sort((a,b)=>(a.lockfile_path ?? "").localeCompare(b.lockfile_path ?? "") || Number(vulnerablePackages.has(b.id))-Number(vulnerablePackages.has(a.id)) || a.id.localeCompare(b.id));
            radius = Math.max(radius+330, ring.length*290/(2*Math.PI));
            ring.forEach((node,i)=>{const angle = 2*Math.PI*i/ring.length-Math.PI/2; positions.set(node.id,{x:radius*Math.cos(angle)-NODE_WIDTH/2,y:radius*Math.sin(angle)-NODE_HEIGHT/2});});
          }
        }
        const flowNodes: Node<CustomNodeData>[] = graph.nodes.map(
          (node) => {
            const isRoot = node.id === "<root>";

            const name = node.name ?? node.id;

            const findingCount =
              vulnerablePackages.get(node.id) ?? 0;

            const vulnerable = findingCount > 0;

            return {
              id: node.id,
              type: "dependency",
              position: positions.get(node.id) ?? { x: 0, y: 0 },
              draggable: false,
              data: {
                title: isRoot ? "PROJECT ROOT" : name,
                version: isRoot
                  ? "Dependency ecosystem"
                  : `${node.version ?? "Unknown"}${node.lockfile_path ? ` · ${node.lockfile_path.replace(/\/?package-lock\.json$/, "") || "root"}` : ""}`,
                kind: isRoot
                  ? "Application"
                  : node.direct
                    ? "Direct"
                    : "Transitive",
                vulnerable,
                findingCount,
                isRoot,
                direct: Boolean(node.direct),
                dimmed: false,
              },
            };
          }
        );

        const flowEdges: Edge[] = graph.edges.map((edge, index) => {
          const highlighted = false;

          return {
            id: `edge-${index}`,
            source: edge.source,
            target: edge.target,
            type: layoutMode === "orbit" ? "straight" : "smoothstep",
            animated: highlighted,
            style: {
              stroke: highlighted ? "#fb5252" : "#526985",
              strokeWidth: highlighted ? 2.2 : 1.3,
              opacity: highlighted ? 0.95 : 0.65,
            },
            markerEnd: {
              type: MarkerType.ArrowClosed,
              color: highlighted ? "#fb5252" : "#526985",
              width: 14,
              height: 14,
            },
          };
        });

        if (!cancelled) {
          setNodes(flowNodes);
          setEdges(flowEdges);
        }
      } catch (error) {
        console.error("Graph layout error:", error);
        if (!cancelled) setLayoutError(true);
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    void generateGraph();

    return () => {
      cancelled = true;
    };
  }, [graph, vulnerablePackages, layoutMode]);

  /* --------------------------------
     SEARCH HIGHLIGHT
  --------------------------------- */

  const displayedNodes = useMemo(() => {
    const query = search.trim().toLowerCase();
    return nodes.map(node => ({...node,
      hidden: mode === "vulnerable" && !node.data.vulnerable && !node.data.isRoot || mode === "paths" && !pathMap.ids.has(node.id) && node.id !== "<root>" || mode === "direct" && !node.data.direct && !node.data.isRoot,
      data:{...node.data, dimmed: !!query && !(`${node.data.title} ${node.id}`.toLowerCase().includes(query))}
    }));
  }, [nodes,search,mode,pathMap]);
  const displayedEdges = useMemo(() => {
    const visible = new Set(displayedNodes.filter(n => !n.hidden).map(n => n.id));
    return edges.map(edge => {
      const active = pathMap.links.has(JSON.stringify([edge.source,edge.target]));
      return {...edge, hidden: !visible.has(edge.source) || !visible.has(edge.target) || (mode === "paths" && !active), animated: active && pathMap.links.size < 150, style:{stroke:active ? "#fb7185" : "#64748b", strokeWidth:active ? 2.5 : 1, opacity:active ? 1 : .4}, markerEnd:{type:MarkerType.ArrowClosed,color:active ? "#fb7185" : "#64748b"}};
    });
  }, [edges,displayedNodes,pathMap,mode]);

  useEffect(() => {
    if (!flow || !nodes.length) return;
    const timer = window.setTimeout(()=>flow.fitView({padding:0.24,duration:450,maxZoom:0.95}),100);
    return ()=>window.clearTimeout(timer);
  }, [flow,nodes,mode]);
  if (!result) {
    return (
      <EmptyState
        title="No dependency graph"
        description="Run a dependency scan to generate your package network."
      />
    );
  }

  if (!graph || graph.nodes.length === 0) {
    return (
      <EmptyState
        title="Graph data unavailable"
        description="The latest scan did not return dependency graph data."
      />
    );
  }

  const directCount = graph.nodes.filter(
    (node) => node.direct && node.id !== "<root>"
  ).length;

  const transitiveCount = graph.nodes.filter(
    (node) => !node.direct && node.id !== "<root>"
  ).length;

  return (
    <div className="space-y-6">

      {/* HEADER */}

      <div className="flex flex-col justify-between gap-4 md:flex-row md:items-center">
        <div>
          <div className="flex items-center gap-3">
            <div className="rounded-xl border border-cyan-500/20 bg-cyan-500/10 p-2">
              <GitBranch className="text-cyan-400" size={24} />
            </div>

            <div>
              <h1 className="text-3xl font-bold tracking-tight text-white">
                Dependency Atlas
              </h1>

              <p className="mt-1 text-sm text-slate-400">
                Explore your software supply chain as an interactive security constellation.
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-4 py-2">
          <Activity size={15} className="text-emerald-400" />
          <span className="text-xs font-semibold text-emerald-300">
            Scan visualization ready
          </span>
        </div>
      </div>

      {/* STATISTICS */}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">

        <StatCard
          label="Total packages"
          value={graph.nodes.length - 1}
          icon={<Package size={19} />}
          color="cyan"
        />

        <StatCard
          label="Direct dependencies"
          value={directCount}
          icon={<GitBranch size={19} />}
          color="blue"
        />

        <StatCard
          label="Transitive dependencies"
          value={transitiveCount}
          icon={<Layers3 size={19} />}
          color="purple"
        />

        <StatCard
          label="Vulnerable installations"
          value={vulnerablePackages.size}
          icon={<ShieldAlert size={19} />}
          color="red"
        />

      </div>

      {/* GRAPH TOOLBAR */}

      <div className="flex flex-col justify-between gap-3 rounded-xl border border-slate-700/70 bg-[#111c2e] p-4 md:flex-row md:items-center">

        <div>
          <h2 className="font-semibold text-white">
            Package relationship map
          </h2>

          <p className="mt-1 text-xs text-slate-400">
            Explore the attack surface. Pink animated edges trace observed root-to-vulnerability paths. Select a vulnerable node to isolate its paths.
          </p>
        </div>

        <select aria-label="Graph filter" className="input-dark md:max-w-xs" value={mode} onChange={e => {setMode(e.target.value);setSelectedNode(null);}}><option value="all">All dependencies</option><option value="paths">Vulnerable dependency paths</option><option value="vulnerable">Vulnerable installations only</option><option value="direct">Direct dependencies</option></select>
        <div className="relative w-full md:max-w-xs">
          <Search
            size={16}
            className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400"
          />

          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Find a package..."
            className="w-full rounded-lg border border-slate-700 bg-[#0b1423] py-2.5 pl-9 pr-3 text-sm text-white outline-none transition focus:border-cyan-500"
          />
        </div>

      </div>

      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-cyan-400/15 bg-[#0c1527] p-3">
        <span className="mr-2 text-xs font-bold uppercase tracking-widest text-cyan-300">View mode</span>
        {[{id:"orbit",name:"Orbital galaxy"},{id:"tree",name:"Hierarchical map"}].map(v=><button key={v.id} onClick={()=>setLayoutMode(v.id)} className={`rounded-lg px-4 py-2 text-xs font-semibold transition ${layoutMode===v.id?"bg-cyan-400/20 text-cyan-200 ring-1 ring-cyan-400/40":"bg-white/5 text-slate-400 hover:text-white"}`}>{v.name}</button>)}
        <button className="button-secondary ml-auto" onClick={()=>flow?.fitView({padding:0.22,duration:500})}>Fit network</button>
        <button className="button-secondary" disabled={!search.trim()} onClick={()=>{const match=displayedNodes.find(n=>!n.hidden&&!n.data.dimmed);if(match) {flow?.fitView({nodes:[{id:match.id}],duration:500,maxZoom:1.1});setSelectedNode(graph.nodes.find(n=>n.id===match.id)??null);}}}>Focus search</button>
        <span className="text-xs text-slate-400">{displayedNodes.filter(n=>!n.hidden).length} visible nodes</span>
      </div>
      {/* LEGEND */}

      <div className="flex flex-wrap gap-x-6 gap-y-3 text-xs text-slate-300">

        <Legend color="#22d3ee" label="Project root" />
        <Legend color="#a78bfa" label="Direct dependency" />
        <Legend color="#64748b" label="Transitive dependency" />
        <Legend color="#fb5252" label="Vulnerable installation" />

      </div>

      {/* GRAPH CANVAS */}

      <div
        className="relative overflow-hidden rounded-2xl border border-violet-400/25 shadow-2xl shadow-violet-950/40"
        style={{
          height: 780,
          background:
            "radial-gradient(ellipse at 50% 45%, #17254a 0%, transparent 55%), radial-gradient(ellipse at 15% 10%, #29194a 0%, transparent 45%), radial-gradient(ellipse at 90% 85%, #073747 0%, transparent 48%), #050914",
        }}
      >

        <div className="pointer-events-none absolute inset-0 opacity-20">
          <div
            className="h-full w-full"
            style={{
              backgroundImage:
                "linear-gradient(rgba(100,116,139,0.12) 1px, transparent 1px), linear-gradient(90deg, rgba(100,116,139,0.12) 1px, transparent 1px)",
              backgroundSize: "38px 38px",
            }}
          />
        </div>

        {layoutError && <div className="absolute inset-0 z-20 grid place-items-center text-rose-300">Graph layout failed. Try rescanning.</div>}
        {loading && (
          <div className="absolute inset-0 z-20 flex items-center justify-center bg-[#0b1423]/80 backdrop-blur-sm">
            <div className="text-center">
              <div className="mx-auto mb-3 h-9 w-9 animate-spin rounded-full border-2 border-slate-600 border-t-cyan-400" />
              <p className="text-sm text-slate-300">
                Building dependency network...
              </p>
            </div>
          </div>
        )}

        <ReactFlow
          onInit={setFlow}
          nodes={displayedNodes}
          edges={displayedEdges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{
            padding: 0.18,
            maxZoom: 0.9,
          }}
          minZoom={0.005}
          onlyRenderVisibleElements
          maxZoom={1.5}
          onNodeClick={(_, node) => {
            const original = graph.nodes.find(
              (item) => item.id === node.id
            );

            setSelectedNode(original ?? null);
          }}
          onPaneClick={() => setSelectedNode(null)}
          proOptions={{ hideAttribution: true }}
        >
          <Background
            variant={BackgroundVariant.Dots}
            color="#344565"
            gap={32}
            size={1.3}
          />

          <Controls
            className="!overflow-hidden !rounded-xl !border !border-slate-600 !bg-[#17263a] [&>button]:!border-slate-600 [&>button]:!bg-[#17263a] [&>button]:!fill-white"
          />

          <MiniMap
            pannable
            zoomable
            maskColor="rgba(5, 10, 20, 0.75)"
            nodeColor={(node) => {
              const original = graph.nodes.find(
                (item) => item.id === node.id
              );

              if (node.id === "<root>") return "#22d3ee";

              if (
                vulnerablePackages.has(node.id)
              ) {
                return "#fb5252";
              }

              return original?.direct ? "#a78bfa" : "#64748b";
            }}
            className="!border !border-slate-600 !bg-[#101b2b]"
          />
        </ReactFlow>

      </div>

      {/* SELECTED PACKAGE DETAILS */}

      {selectedNode && (
        <div className="overflow-hidden rounded-2xl border border-cyan-500/20 bg-[#111c2e]">

          <div className="flex items-center justify-between border-b border-slate-700/70 p-5">

            <div>
              <div className="flex items-center gap-2">
                <Package size={19} className="text-cyan-400" />

                <h2 className="text-lg font-bold text-white">
                  {selectedNode.name ?? selectedNode.id}
                </h2>
              </div>

              <p className="mt-1 text-xs text-slate-400">
                Package inspection
              </p>
            </div>

            <button
              onClick={() => setSelectedNode(null)}
              className="rounded-lg p-2 text-slate-400 transition hover:bg-slate-700 hover:text-white"
              aria-label="Close package details"
            >
              <X size={18} />
            </button>

          </div>

          <div className="grid gap-4 p-5 sm:grid-cols-3">

            <Detail
              label="Installed version"
              value={selectedNode.version ?? "Unknown"}
            />

            <Detail
              label="Dependency type"
              value={
                selectedNode.id === "<root>"
                  ? "Project root"
                  : selectedNode.direct
                    ? "Direct dependency"
                    : "Transitive dependency"
              }
            />

            <Detail
              label="Dependency depth"
              value={String(selectedNode.depth ?? "Unknown")}
            />

          </div>

          <div className="px-5 pb-4 text-xs text-slate-400">{selectedNode.lockfile_path && <span className="text-cyan-300">Project: {selectedNode.lockfile_path} · </span>}Scopes: {selectedNode.scope?.join(", ") || "Unknown"} · Installation: <span className="break-all">{selectedNode.id}</span></div>
          {selectedFindings.some(v => v.dependency_paths_truncated) && <p className="px-5 pb-3 text-xs text-amber-300">Some paths were truncated by the scanner; highlighted routes are observed paths only.</p>}
          {selectedFindings.length > 0 && (
            <div className="border-t border-slate-700/70 p-5">

              <h3 className="mb-4 flex items-center gap-2 font-semibold text-red-300">
                <ShieldAlert size={18} />
                Security findings ({selectedFindings.length})
              </h3>

              <div className="space-y-3">

                {selectedFindings.map((finding) => (
                  <div
                    key={finding.id}
                    className="rounded-xl border border-red-500/20 bg-red-500/5 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-white">
                        {finding.id}
                      </span>

                      <span className="rounded-full bg-red-500/15 px-3 py-1 text-xs font-bold text-red-300">
                        {finding.risk_level ?? "Unknown"}
                      </span>
                    </div>

                    <p className="mt-2 text-sm text-slate-300">
                      {finding.summary}
                    </p>

                    <p className="mt-3 text-xs text-slate-400">
                      CVSS: {finding.cvss_score ?? "Unavailable"}
                      {" · "}
                      Risk score: {finding.risk_score ?? "Unknown"}
                    </p>
                  </div>
                ))}

              </div>
            </div>
          )}

          {selectedFindings.length === 0 && (
            <div className="border-t border-slate-700/70 p-5 text-sm text-emerald-300">
              <ShieldCheck className="mr-2 inline" size={16} />
              No vulnerability findings returned for this installation.
            </div>
          )}

        </div>
      )}

      <p className="text-center text-xs text-slate-500">
        Dependency relationships are derived from the uploaded package-lock.json.
        Vulnerability highlights are based on the latest scan findings.
      </p>

    </div>
  );
};

/* --------------------------------
   SMALL REUSABLE COMPONENTS
--------------------------------- */

const StatCard = ({
  label,
  value,
  icon,
  color,
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
  color: string;
}) => {
  const colors: Record<string, string> = {
    cyan: "text-cyan-400 bg-cyan-400/10 border-cyan-400/20",
    blue: "text-blue-400 bg-blue-400/10 border-blue-400/20",
    purple: "text-purple-400 bg-purple-400/10 border-purple-400/20",
    red: "text-red-400 bg-red-400/10 border-red-400/20",
  };

  return (
    <div className="rounded-xl border border-slate-700/70 bg-[#111c2e] p-4 transition duration-300 hover:-translate-y-1 hover:border-slate-500">
      <div
        className={`mb-3 flex h-9 w-9 items-center justify-center rounded-lg border ${colors[color]}`}
      >
        {icon}
      </div>

      <p className="text-2xl font-bold text-white">{value}</p>

      <p className="mt-1 text-xs text-slate-400">{label}</p>
    </div>
  );
};

const Legend = ({
  color,
  label,
}: {
  color: string;
  label: string;
}) => (
  <div className="flex items-center gap-2">
    <span
      className="h-3 w-3 rounded-full"
      style={{
        background: color,
        boxShadow: `0 0 9px ${color}88`,
      }}
    />
    {label}
  </div>
);

const Detail = ({
  label,
  value,
}: {
  label: string;
  value: string;
}) => (
  <div className="rounded-xl border border-slate-700/70 bg-[#0b1423] p-4">
    <p className="text-xs text-slate-400">{label}</p>
    <p className="mt-2 break-words text-sm font-semibold text-white">
      {value}
    </p>
  </div>
);

export default DependencyGraph;





