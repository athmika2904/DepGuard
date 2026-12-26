import ResearchEnhancement from '../components/researchEnhancement.tsx';
import type { Ranking } from '../research/phase4';
import { useContext, useState } from 'react';
import {useDraftState} from '../research/sessionDraft.ts';
import { ScanResultContext } from '../App';
import { uploadLockfile } from '../api/client';
import type { ScanResult } from '../types';

type Propagation = {root:string; exposed:number; isolated:number; alternative:number; risk_removed:number};
type Analysis = {rankings:Ranking[]; propagation:Propagation[]; plan:{roots:string[]; isolated:string[]; risk_removed:number; risk_total:number; method:string; budget:number}; warnings:string[]; partial:boolean; unreachable_findings:number; epss_count:number; kev_available:boolean};
type Comparison = {comparable:boolean; before:number; after:number; no_longer_observed:string[][]; new:string[][]; persistent:string[][]; warning:string};
async function post<T>(path:string, data:unknown):Promise<T>{
  const res=await fetch('/api/research/'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  if(!res.ok) throw new Error(`Research API failed (${res.status})`);
  return res.json();
}
const panel='rounded-2xl border border-slate-700 bg-slate-900/70 p-5';
const btn='rounded-xl bg-violet-600 px-4 py-2 text-white disabled:opacity-40';
export default function ResearchLab(){
  const {result,accountId}=useContext(ScanResultContext);
  if(!result)return <div className={panel}>Run a manual or GitHub scan first, then return to Research Lab.</div>;
  const draftKey=result.workspace_id ? accountId+':'+result.workspace_id : '';
  return <ResearchWorkspace key={draftKey || 'unsaved'} result={result} draftKey={draftKey}/>;
}
function ResearchWorkspace({result,draftKey}:{result:ScanResult;draftKey:string}){
  const [analysis,setAnalysis]=useDraftState<Analysis|null>(draftKey,'analysis',null);
  const [comparison,setComparison]=useDraftState<Comparison|null>(draftKey,'comparison',null);
  const [budget,setBudget]=useDraftState(draftKey,'budget',2);
  const baseline=analysis ? result : null;
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [sameProject,setSameProject]=useDraftState(draftKey,'sameProject',false);
  async function run(){if(!result)return;setBusy(true);setError('');setAnalysis(null);setComparison(null);try{const data=await post<Analysis>('analyze',{scan:result,budget});setAnalysis(data);}catch(e){setError(String(e));}finally{setBusy(false);}}
  async function verify(file:File){if(!baseline||!sameProject)return;setBusy(true);setError('');setComparison(null);try{const after=await uploadLockfile(file, "", false);setComparison(await post<Comparison>('compare',{before:baseline,after}));}catch(e){setError(String(e));}finally{setBusy(false);}}
  function download(){if(!analysis)return;const url=URL.createObjectURL(new Blob([JSON.stringify({analysis,comparison},null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='depguard-research.json';a.click();URL.revokeObjectURL(url);}
  return <div className="space-y-6 text-slate-200">
    <header className={panel+' bg-gradient-to-br from-violet-950 to-slate-900'}><p className="text-xs uppercase tracking-widest text-cyan-300">Experimental security research</p><h1 className="mt-2 text-3xl font-bold text-white">DepGuard Research Lab</h1><p className="mt-2 text-slate-400">Threat-aware ranking · Alternative paths · Remediation evidence</p><div className="mt-5 flex flex-wrap gap-3 items-center"><label>Intervention budget <select className="rounded bg-slate-800 p-2" value={budget} onChange={e=>setBudget(Number(e.target.value))} disabled={busy}>{[1,2,3].map(n=><option key={n}>{n}</option>)}</select></label><button className={btn} disabled={busy} onClick={run}>{busy?'Working…':'Run research analysis'}</button><button className={btn} disabled={!analysis||busy} onClick={download}>Export experiment JSON</button></div></header>
    {error&&<p role="alert" className="text-rose-300">{error}</p>}
    {analysis&&baseline===result&&<>
      <section className={panel}><h2 className="text-xl font-bold">01 / Threat-aware contextual ranking</h2><p className="text-sm text-slate-400">40% CVSS · 30% EPSS · 20% structural context · 10% KEV. Midpoint is an experimental ranking, not a calibrated risk probability. Intervals reflect missing factor values, not statistical confidence.</p><p className="mt-2 text-cyan-300">EPSS records: {analysis.epss_count} · KEV feed: {analysis.kev_available?'available':'unavailable'}</p>{analysis.partial&&<p className="text-amber-300">Partial scan: results are incomplete.</p>}{analysis.warnings.map((w,i)=><p key={i} className="text-amber-300">{w}</p>)}<div className="mt-4 overflow-auto"><table className="w-full text-left text-sm"><thead className="text-slate-400"><tr>{['Package / installation','CVSS rank','Original rank','New rank','Score interval','EPSS','KEV','Evidence'].map(s=><th className="p-2" key={s}>{s}</th>)}</tr></thead><tbody>{analysis.rankings.map((r,i)=><tr className="border-t border-slate-700" key={i}><td className="p-2"><b>{r.package}@{r.version}</b><div className="text-xs text-slate-400 break-all">{r.id} · {r.node}</div></td><td>{r.cvss_rank??'—'}</td><td>{r.original_rank??'—'}</td><td>{r.score_rank}</td><td>{r.lower}–{r.upper}<div className="relative h-2 w-24 rounded bg-slate-700"><div className="absolute h-2 rounded bg-cyan-400" style={{left:r.lower+'%',width:Math.max(1,r.upper-r.lower)+'%'}}/></div></td><td>{r.epss==null?'Unknown':(r.epss*100).toFixed(2)+'%'}</td><td>{r.kev==null?'Unknown':r.kev?'Listed':'Not listed'}</td><td>{Math.round(r.coverage*100)}%</td></tr>)}</tbody></table></div></section>
      <section className={panel}><h2 className="text-xl font-bold">02 / Counterfactual propagation</h2><p className="text-sm text-slate-400">Simulate removing one root dependency edge, without modifying any files. Alternative paths are retained. Package reachability is not function-level exploitability. Unreachable findings: {analysis.unreachable_findings}.</p><div className="mt-4 overflow-auto"><table className="w-full text-left text-sm"><thead><tr>{['Introducing dependency','Exposed installations','Isolated','Alternative paths remain','Risk mass removed'].map(s=><th key={s} className="p-2">{s}</th>)}</tr></thead><tbody>{analysis.propagation.map(r=><tr key={r.root} className="border-t border-slate-700"><td className="p-2 break-all">{r.root}</td><td>{r.exposed}</td><td>{r.isolated}</td><td>{r.alternative}</td><td>{r.risk_removed.toFixed(1)}</td></tr>)}</tbody></table></div></section>
      <section className={panel}><h2 className="text-xl font-bold">03 / Budgeted remediation experiment</h2><p className="text-sm text-slate-400">{analysis.plan.method==='exact'?'Exact search within the selected budget':'Greedy approximation (search limit exceeded)'} · budget {analysis.plan.budget}. These are structural intervention candidates, not validated upgrades.</p><div className="mt-4 grid gap-3 md:grid-cols-2"><div className="rounded-xl bg-slate-800 p-4"><p>Potential isolated risk mass</p><b className="text-2xl text-cyan-300">{analysis.plan.risk_removed.toFixed(1)} / {analysis.plan.risk_total.toFixed(1)}</b></div><div className="rounded-xl bg-slate-800 p-4"><p>Potential isolated installations</p><b className="text-2xl text-violet-300">{analysis.plan.isolated.length}</b></div></div><ul className="mt-3 space-y-1">{analysis.plan.roots.map(r=><li key={r} className="break-all">{r}</li>)}</ul><h3 className="mt-6 font-bold">Validate a candidate lockfile</h3><p className="text-sm text-slate-400">Generate an updated lockfile separately, run your project tests, and upload it to compare observed findings. DepGuard does not install packages or verify runtime compatibility.</p>{baseline?.projects?.length||baseline?.lockfile_paths?.length?<p className="mt-3 text-amber-300">For repository scans, use a manual baseline scan of the same single lockfile first. Repository-wide paired validation is not yet supported.</p>:<><label className="mt-3 flex gap-2"><input type="checkbox" checked={sameProject} onChange={e=>setSameProject(e.target.checked)}/>I confirm the candidate belongs to the same project and scan scope.</label><input className="mt-3" type="file" accept=".json" disabled={busy||!sameProject} onChange={e=>{const f=e.target.files?.[0];if(f)void verify(f);e.target.value='';}}/></>}{comparison&&<div className="mt-4 space-y-2"><p>{comparison.warning}</p><p>Before: {comparison.before} · After: {comparison.after}</p>{comparison.comparable?<><p className="text-emerald-300">No longer observed: {comparison.no_longer_observed.length}</p><p className="text-rose-300">New findings: {comparison.new.length}</p>{comparison.no_longer_observed.map((x,i)=><p className="text-xs break-all" key={i}>{x.join(' · ')}</p>)}</>:<p className="text-amber-300">Partial scan: resolution comparison withheld.</p>}</div>}</section>
      <ResearchEnhancement scan={result} rankings={analysis.rankings} draftKey={draftKey}/>
    </>}
  </div>;
}

