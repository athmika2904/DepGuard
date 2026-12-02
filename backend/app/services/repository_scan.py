"""Repository scan policies and collision-safe aggregation of independent npm projects."""
from __future__ import annotations

from copy import deepcopy
from pathlib import PurePosixPath
from time import perf_counter
from typing import Any

from . import github_client as gh
from .scan_service import ScanServiceError, count_dependencies, scan_lockfile_data, summarize_contextual_levels

POLICIES = {'frontend', 'backend', 'all'}
PREFIX = '@mode:'
MAX_PROJECTS = 30
FRONTEND = {'frontend', 'front-end', 'client', 'clientpage', 'web', 'ui', 'app', 'mobile'}
BACKEND = {'backend', 'back-end', 'server', 'api', 'service', 'services'}


def classify(path: str) -> str:
    for part in reversed(PurePosixPath(path).parts[:-1]):
        if part.lower() in FRONTEND:
            return 'frontend'
        if part.lower() in BACKEND:
            return 'backend'
    return 'other'


def policy_mode(path: str) -> str | None:
    return path[len(PREFIX):] if path.startswith(PREFIX) and path[len(PREFIX):] in POLICIES else None


async def select_paths(token: str, repo: str, sha: str, mode: str) -> list[str]:
    paths = await gh.discover_lockfiles(token, repo, sha)
    selected = [p for p in paths if mode == 'all' or classify(p) == mode]
    if not selected:
        raise gh.GitHubError(404, f'No {mode} lockfiles matched. Use Custom scan. Detected: ' + ', '.join(paths[:30]))
    if len(selected) > MAX_PROJECTS:
        raise gh.GitHubError(413, f'Scan scope contains {len(selected)} lockfiles; limit is {MAX_PROJECTS}. Use Custom scan.')
    return selected


def merge_projects(projects: list[tuple[str, dict]], failures: dict[str, str], elapsed_ms: float, mode: str, selected: list[str]) -> dict[str, Any]:
    """Keep each lockfile's original risk context; namespace every installation and path."""
    summary = dict.fromkeys(('critical','high','medium','low','unknown','total'), 0)
    out: dict[str, Any] = {'status': 'partial' if failures else 'complete', 'vulnerabilities': {}, 'errors': {},
        'graph': {'nodes': [{'id':'<root>', 'name':'Repository root', 'depth':0}], 'edges': []},
        'risk_summary': summary, 'scan_duration_ms': sum(p.get('scan_duration_ms') or 0 for _,p in projects),
        'repository_duration_ms': elapsed_ms, 'scan_mode': mode, 'lockfile_paths': selected, 'projects': [],
        'remediation_leverage': {'total_vulnerable_installations':0,'total_advisories':0,'total_observed_vulnerable_paths':0,'path_counts_are_lower_bounds':False,'candidates':[], 'method':'Independent project candidates; coverage is relative to the complete repository. Validate upgrades in the originating project.'}}
    lev = out['remediation_leverage']
    unique = set()
    for path, payload in projects:
        def ns(node: str) -> str:
            return '<root>' if node == '<root>' else f'{path}::{node}'
        findings = payload.get('vulnerabilities') or {}
        out['projects'].append({'path':path,'kind':classify(path),'status':payload['status'], 'dependency_count':count_dependencies(payload), 'risk_summary':payload['risk_summary'], 'contextual_summary':summarize_contextual_levels(payload),'scan_duration_ms':payload.get('scan_duration_ms')})
        if payload['status'] != 'complete': out['status'] = 'partial'
        for key, value in payload['risk_summary'].items():
            if key in summary: summary[key] += value
        for node in (payload.get('graph') or {}).get('nodes', []):
            if node['id'] == '<root>': continue
            item = deepcopy(node); item['id'] = ns(node['id']); item['lockfile_path'] = path
            if isinstance(item.get('parents'), list): item['parents'] = [ns(x) for x in item['parents']]
            out['graph']['nodes'].append(item)
        for edge in (payload.get('graph') or {}).get('edges', []):
            out['graph']['edges'].append({**edge,'source':ns(edge['source']),'target':ns(edge['target'])})
        for node, rows in findings.items():
            copies = deepcopy(rows)
            for row in copies:
                row['lockfile_path'] = path
                if row.get('dependency_paths') is not None: row['dependency_paths'] = [[ns(x) for x in route] for route in row['dependency_paths']]
                unique.add((row.get('id'),row.get('package_name'),row.get('installed_version')))
            out['vulnerabilities'][ns(node)] = copies
        out['errors'].update({f'{path}::{k}':v for k,v in (payload.get('errors') or {}).items()})
        source = payload.get('remediation_leverage') or {}
        for key in ('total_vulnerable_installations','total_advisories','total_observed_vulnerable_paths'): lev[key] += source.get(key,0)
        lev['path_counts_are_lower_bounds'] |= bool(source.get('path_counts_are_lower_bounds'))
        for candidate in source.get('candidates',[]):
            lev['candidates'].append({**candidate,'node_id':ns(candidate['node_id']),'lockfile_path':path})
    for path, error in failures.items():
        out['projects'].append({'path':path,'kind':classify(path),'status':'failed','error':error})
        out['errors'][f'{path}::scan'] = error
    total = lev['total_vulnerable_installations']
    for candidate in lev['candidates']:
        candidate['coverage_percent'] = round(100*candidate['affected_vulnerable_installations']/total,1) if total else 0
    lev['candidates'].sort(key=lambda c: (-c['affected_vulnerable_installations'],-c['affected_advisories'],-c['affected_dependency_paths'],c['node_id']))
    out['unique_findings'] = len(unique)
    return out


async def scan_projects(token: str, repo: str, sha: str, mode: str, scanner, paths: list[str] | None = None) -> dict:
    started = perf_counter()
    selected = paths if paths is not None else await select_paths(token, repo, sha, mode)
    results, failures = [], {}
    for path in selected:
        try:
            data = await gh.fetch_lockfile(token, repo, sha, path)
            results.append((path, await scan_lockfile_data(data, scanner=scanner)))
        except (gh.GitHubError, ScanServiceError) as exc:
            failures[path] = str(exc)
    if not results:
        raise ScanServiceError(400, 'All lockfile scans failed: ' + '; '.join(f'{p}: {e}' for p,e in failures.items()))
    return merge_projects(results, failures, round((perf_counter()-started)*1000,2), mode, selected)
