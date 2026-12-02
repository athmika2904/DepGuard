"""Regression tests for multi-lockfile repository scanning (mock GitHub)."""
from test_github_phase2 import client, login, LOCKFILE, gh
from app.services.repository_scan import merge_projects

PATHS = ['clientpage/package-lock.json', 'server/package-lock.json']


def test_complete_repository_and_rescan(client, monkeypatch):
    calls = []
    async def discover(token, repo, sha):
        assert sha == 'a' * 40
        return PATHS
    async def fetch(token, repo, sha, path):
        calls.append((sha, path))
        return LOCKFILE
    monkeypatch.setattr(gh, 'discover_lockfiles', discover)
    monkeypatch.setattr(gh, 'fetch_lockfile', fetch)
    login(client)
    assert client.get('/api/github/lockfiles', params={'full_name':'alice/app','branch':'main'}).json()['lockfiles'] == [{'path':PATHS[0],'kind':'frontend'}, {'path':PATHS[1],'kind':'backend'}]
    response = client.post('/api/github/scan', json={'full_name':'alice/app','mode':'all'})
    assert response.status_code == 202
    scan_id = response.json()['id']
    result = client.get(f'/api/github/scans/{scan_id}/result').json()
    assert result['status'] == 'complete'
    assert result['lockfile_paths'] == PATHS
    assert len(result['projects']) == 2
    assert {n['id'] for n in result['graph']['nodes']} == {'<root>', *(f'{p}::node_modules/x' for p in PATHS)}
    assert result['repository_duration_ms'] >= 0
    assert calls == [('a'*40,p) for p in PATHS]
    assert client.post(f'/api/github/scans/{scan_id}/rescan').status_code == 202
    assert len(calls) == 4


def test_partial_repository_scan(client, monkeypatch):
    async def discover(*args): return PATHS
    async def fetch(token, repo, sha, path):
        if path == PATHS[1]: raise gh.GitHubError(404, 'missing file')
        return LOCKFILE
    monkeypatch.setattr(gh,'discover_lockfiles',discover)
    monkeypatch.setattr(gh,'fetch_lockfile',fetch)
    login(client)
    response = client.post('/api/github/scan',json={'full_name':'alice/app','mode':'all'})
    result = client.get(f"/api/github/scans/{response.json()['id']}/result").json()
    assert result['status'] == 'partial'
    assert result['projects'][1]['status'] == 'failed'
    assert 'missing file' in result['projects'][1]['error']


def test_aggregate_keeps_identical_installations_separate():
    path = 'node_modules/x'
    payload = {'status':'complete','risk_summary':{'total':1,'high':1},'graph':{'nodes':[{'id':'<root>'},{'id':path}],'edges':[{'source':'<root>','target':path}]}, 'vulnerabilities':{path:[{'id':'CVE-test','package_name':'x','installed_version':'1','dependency_paths':[['<root>',path]],'contextual_risk_level':'high'}]}}
    result = merge_projects([(p,payload) for p in PATHS],{},10,'all',PATHS)
    assert result['risk_summary']['total'] == 2
    assert result['unique_findings'] == 1
    for p in PATHS:
        row = result['vulnerabilities'][f'{p}::{path}'][0]
        assert row['lockfile_path'] == p
        assert row['dependency_paths'] == [['<root>',f'{p}::{path}']]
