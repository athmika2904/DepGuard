import type { ScanResult, Vulnerability } from '../types';
import { valid, validRange, satisfies, gt, diff } from 'semver';

export type Ranking = {node:string; id:string; package:string; version:string; cvss:number|null; original:number|null; score:number; lower:number; upper:number; coverage:number; kev:boolean|null; epss:number|null; cvss_rank:number|null; original_rank:number|null; score_rank:number; factors?:Record<string,number|null>};
export const weights = {cvss:.4, epss:.3, context:.2, kev:.1};
type Factor = keyof typeof weights;
export const keyOf=(r:Ranking)=>JSON.stringify([r.node,r.id,r.package,r.version]);
export function findings(scan:ScanResult, scope:string){
  return Object.entries(scan.vulnerabilities).flatMap(([node, rows])=>rows.filter(v=>!scope || v.lockfile_path===scope || node.startsWith(scope+'::')).map(v=>({node,v})));
}
export type Evidence={file:string;line:number;specifier:string};
export async function sourceUsage(files:File[]){
  const ts=await import('typescript');
  const evidence:Record<string,Evidence[]>=Object.create(null); let parsed=0, skipped=0;
  for(const file of files){
    const name=file.webkitRelativePath||file.name;
    if(!/\.(?:[cm]?[jt]s|[jt]sx)$/i.test(name)||/(^|\/)(node_modules|dist|build|\.git)\//.test(name)||file.size>1024*1024){skipped++;continue;}
    const source=ts.createSourceFile(name,await file.text(),ts.ScriptTarget.Latest,true); parsed++;
    function add(node:import('typescript').Node|undefined){
      if(!node||!ts.isStringLiteralLike(node))return;
      const specifier=node.text;
      if(!/^(?:@[a-zA-Z0-9_.-]+\/)?[a-zA-Z0-9_][a-zA-Z0-9_.-]*(?:\/|$)/.test(specifier)||specifier.startsWith('node:'))return;
      const pkg=specifier.split('/').slice(0,specifier.startsWith('@')?2:1).join('/');
      (evidence[pkg]??=[]).push({file:name,line:source.getLineAndCharacterOfPosition(node.getStart(source)).line+1,specifier});
    }
    function visit(n:import('typescript').Node){
      if(ts.isImportDeclaration(n)&&!n.importClause?.isTypeOnly)add(n.moduleSpecifier);
      if(ts.isExportDeclaration(n)&&!n.isTypeOnly)add(n.moduleSpecifier);
      if(ts.isImportEqualsDeclaration(n)&&!n.isTypeOnly&&ts.isExternalModuleReference(n.moduleReference))add(n.moduleReference.expression);
      if(ts.isCallExpression(n)&&(n.expression.kind===ts.SyntaxKind.ImportKeyword||(ts.isIdentifier(n.expression)&&n.expression.text==='require')))add(n.arguments[0]);
      ts.forEachChild(n,visit);
    } visit(source);
  }
  return {evidence,parsed,skipped};
}
export type Manifest=Record<string,unknown>;
export function candidates(v:Vulnerability, manifest:Manifest|null){
  const sections=['dependencies','devDependencies','optionalDependencies','peerDependencies'];
  const ranges=sections.flatMap(section=>{const obj=manifest?.[section]; if(!obj||typeof obj!=='object')return [];const value=(obj as Record<string,unknown>)[v.package_name];return typeof value==='string'?[{section,range:value}]:[];});
  return [...new Set([...(v.recommended_fixed_versions??[]),...(v.fixed_versions??[])])].map(version=>{
    const comparable=!!valid(version)&&!!valid(v.installed_version);
    const upgrade=comparable&&gt(version,v.installed_version);
    const change=comparable?diff(v.installed_version,version):null;
    const status=!comparable?'Unknown version':!upgrade?'Not a forward upgrade':!v.direct?'Transitive: parent constraints unknown':!ranges.length?'Manifest constraint unavailable':ranges.some(r=>!validRange(r.range))?'Unsupported constraint':ranges.every(r=>satisfies(version,r.range))?'Within declared ranges':'Outside declared range';
    return {version,change:change??'unknown',status,ranges};
  });
}
export type EvaluationRow={name:string;count:number;topOverlap:number|null;meanRankShift:number|null;precision:number|null;top:string[]};
export function evaluate(rows:Ranking[], k:number, labels:Record<string,boolean>|null){
  // Common cohort: only findings with both baseline scores; missing threat factors retain midpoint policy.
  const cohort=rows.filter(r=>r.cvss!=null&&r.original!=null&&r.factors);
  const order=(score:(r:Ranking)=>number)=>[...cohort].sort((a,b)=>score(b)-score(a)||keyOf(a).localeCompare(keyOf(b)));
  const full=order(r=>r.score); const rank=new Map(full.map((r,i)=>[keyOf(r),i])); const n=Math.min(k,cohort.length); const top=new Set(full.slice(0,n).map(keyOf));
  const validLabels=!!labels&&cohort.length>0&&cohort.every(r=>typeof labels[keyOf(r)]==='boolean');
  const model=(omit?:Factor)=>(r:Ranking)=>{const keys=(Object.keys(weights) as Factor[]).filter(x=>x!==omit);const total=keys.reduce((s,x)=>s+weights[x],0);return keys.reduce((s,x)=>s+weights[x]*(r.factors?.[x]??(x==='epss'&&r.epss!=null?(r.epss*100+100)/2:50)),0)/total;};
  const methods:[string,Ranking[]][]=[['CVSS only',order(r=>r.cvss!)],['Original contextual',order(r=>r.original!)],['Enhanced (all factors)',full],...(Object.keys(weights) as Factor[]).map(x=>['Without '+x.toUpperCase(),order(model(x))] as [string,Ranking[]])];
  const results:EvaluationRow[]=methods.map(([name,list])=>({name,count:list.length,topOverlap:n?list.slice(0,n).filter(r=>top.has(keyOf(r))).length/n:null,meanRankShift:list.length?list.reduce((s,r,i)=>s+Math.abs(i-rank.get(keyOf(r))!),0)/list.length:null,precision:validLabels&&n?list.slice(0,n).filter(r=>labels![keyOf(r)]).length/n:null,top:list.slice(0,n).map(keyOf)}));
  return {results,cohort:cohort.map(keyOf),excluded:rows.length-cohort.length,k:n,validLabels};
}
