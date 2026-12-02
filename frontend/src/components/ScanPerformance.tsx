import { Activity, Timer, Zap } from "lucide-react";
import type { ScanResult } from "../types";
export default function ScanPerformance({ result }: { result: ScanResult }) {
  const ms = result.scan_duration_ms;
  const count = result.graph?.nodes.filter(n => n.id !== "<root>").length ?? 0;
  return <section className="panel p-5"><div className="flex items-center gap-2 text-cyan-300"><Activity size={18}/> <h2 className="font-bold">Scan performance</h2></div><div className="mt-4 grid gap-3 sm:grid-cols-3">
    <div className="rounded-xl bg-white/[0.04] p-4"><Timer size={18}/><p className="eyebrow mt-2">Backend scan latency</p><p className="text-2xl font-bold text-white">{ms == null ? "Unavailable" : `${(ms/1000).toFixed(2)} s`}</p></div>
    <div className="rounded-xl bg-white/[0.04] p-4"><Zap size={18}/><p className="eyebrow mt-2">Dependency throughput</p><p className="text-2xl font-bold text-cyan-300">{ms != null && ms > 0 ? `${(count*1000/ms).toFixed(1)}/s` : "Unavailable"}</p></div>
    <div className="rounded-xl bg-white/[0.04] p-4"><Activity size={18}/><p className="eyebrow mt-2">{result.repository_duration_ms != null ? "Repository fetch + scan" : "Upload round trip"}</p><p className="text-2xl font-bold text-white">{(result.repository_duration_ms ?? result.client_duration_ms) == null ? "Unavailable" : `${((result.repository_duration_ms ?? result.client_duration_ms)!/1000).toFixed(2)} s`}</p></div>
  </div><p className="mt-3 text-xs text-slate-400">Measured wall-clock time, including OSV lookups. Throughput counts installed dependency nodes, not API requests. GitHub retrieval time is excluded from backend latency.</p></section>;
}

