"""Experimental DepGuard research analysis; no runtime exploitability claims."""
from __future__ import annotations
import re
from itertools import combinations
import networkx as nx

WEIGHTS = {'cvss': .4, 'epss': .3, 'context': .2, 'kev': .1}
CVE = re.compile(r'CVE-\d{4}-\d{4,}', re.I)

def cves(row):
    return sorted({x.upper() for x in [str(row.get('id','')), *(row.get('aliases') or [])] if CVE.fullmatch(x)})

def number(x, maximum):
    return float(x) if isinstance(x, (float,int)) and not isinstance(x,bool) and 0 <= x <= maximum else None

def risk(row, epss, kev):
    ids = cves(row)
    cvss = number(row.get('cvss_score'),10)
    probs = [number(epss.get(c),1) for c in ids]
    known = [p for p in probs if p is not None]
    active = None if not ids or kev is None else any(c in kev for c in ids)
    values = {'cvss': None if cvss is None else cvss*10,
              'epss': max(known)*100 if known and len(known)==len(ids) else None,
              'context': number(row.get('context_score'),100), 'kev': None if active is None else 100*int(active)}
    lower = sum(WEIGHTS[k]*(v if v is not None else (max(known)*100 if k=='epss' and known else 0)) for k,v in values.items())
    upper = sum(WEIGHTS[k]*(100 if v is None else v) for k,v in values.items())
    return {'lower':round(lower,2),'upper':round(upper,2),'score':round((lower+upper)/2,2), 'coverage':round(sum(WEIGHTS[k] for k,v in values.items() if v is not None),2),'kev':active,'epss':max(known) if known else None,'factors':values}

def analyze(payload, epss=None, kev=None, budget=2):
    epss = epss or {}; graph = nx.DiGraph(); source = payload.get('graph') or {}
    graph.add_nodes_from(n['id'] for n in source.get('nodes',[]))
    graph.add_edges_from((e['source'],e['target']) for e in source.get('edges',[]))
    if '<root>' not in graph: raise ValueError('Scan has no dependency root')
    reachable = nx.descendants(graph,'<root>'); roots = sorted(graph.successors('<root>'))
    rows=[]; weights={}
    for node, findings in (payload.get('vulnerabilities') or {}).items():
        for i,f in enumerate(findings):
            r=risk(f,epss,kev); rows.append({'node':node,'id':f.get('id'),'package':f.get('package_name'),'version':f.get('installed_version'),'cvss':f.get('cvss_score'),'original':f.get('contextual_risk_score'),**r})
            # Risk mass is an experimental objective, not probability.
            if node in reachable: weights[node]=weights.get(node,0)+r['score']
    def rank(key):
        ordered=sorted(enumerate(rows),key=lambda t:(t[1][key] is None,-(t[1][key] or 0),t[0]))
        for i,(_,r) in enumerate(ordered): r[key+'_rank']=i+1 if r[key] is not None else None
    for key in ('cvss','original','score'): rank(key)
    # Root-edge reachability after removal equals union of descendants of remaining direct roots.
    # Remove root first to prevent cycles from incorrectly restoring removed edges.
    sub=graph.copy(); sub.remove_node('<root>')
    branches={r:({r}|nx.descendants(sub,r)) & weights.keys() for r in roots}
    introducers={n:{r for r,covered in branches.items() if n in covered} for n in weights}
    def removed(selected):
        return {n for n,parents in introducers.items() if parents and parents <= selected}
    def value(nodes): return round(sum(weights[n] for n in nodes),4)
    candidates=[]
    for r in roots:
        if not branches[r]: continue
        lost=removed({r}); candidates.append({'root':r,'exposed':len(branches[r]),'isolated':len(lost),'alternative':len(branches[r]-lost),'risk_removed':value(lost)})
    candidates.sort(key=lambda c:(-c['risk_removed'],-c['exposed'],c['root']))
    relevant=sorted(r for r in roots if branches[r]); budget=max(1,min(int(budget),3))
    # Bound exact enumeration; fall back to greedy marginal gain, with exposure tie-break.
    import math
    count=sum(math.comb(len(relevant),k) for k in range(1,min(budget,len(relevant))+1))
    selected=set(); method='exact' if count<=20000 else 'greedy'
    if method=='exact':
        best=0
        for k in range(1,min(budget,len(relevant))+1):
            for combo in combinations(relevant,k):
                score=value(removed(set(combo)))
                if score>best: best=score; selected=set(combo)
    else:
        for _ in range(min(budget,len(relevant))):
            r=max((r for r in relevant if r not in selected),key=lambda r:(value(removed(selected|{r})),len(branches[r]),r)); selected.add(r)
    lost=removed(selected)
    return {'rankings':sorted(rows,key=lambda r:r['score_rank']),'propagation':candidates,'plan':{'roots':sorted(selected),'isolated':sorted(lost),'risk_removed':value(lost),'risk_total':value(weights),'method':method,'budget':budget},'unreachable_findings':sum(r['node'] not in reachable for r in rows),'partial':payload.get('status')!='complete'}

def compare(before, after):
    def findings(p):
        # Exact advisory identity + package + installation; version changes alone are not fixes.
        return {(str(node),str(f.get('id')),str(f.get('package_name'))) for node,fs in (p.get('vulnerabilities') or {}).items() for f in fs}
    a,b=findings(before),findings(after)
    complete=before.get('status')==after.get('status')=='complete'
    return {'comparable':complete,'no_longer_observed':[list(x) for x in sorted(a-b)] if complete else [],'new':[list(x) for x in sorted(b-a)] if complete else [],'persistent':[list(x) for x in sorted(a&b)],'before':len(a),'after':len(b),'warning':'Compare the same project and scan scope. Installation moves or advisory ID changes may affect matching; runtime compatibility is not verified.'}
