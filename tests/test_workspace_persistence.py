"""Regression tests for refresh, isolation, and replacement of active scans."""
import json
from types import SimpleNamespace
import networkx as nx
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services import workspace, account_service

mongomock = pytest.importorskip("mongomock")
from mongomock.gridfs import enable_gridfs_integration

@pytest.fixture
def db(monkeypatch):
    enable_gridfs_integration()
    db = mongomock.MongoClient().depguard
    monkeypatch.setattr(workspace, "get_db", lambda: db)
    monkeypatch.setattr(account_service, "get_db", lambda: db)
    return db

def sample(n=1):
    return {"status": "complete", "vulnerabilities": {},
            "errors": {}, "graph": {"nodes": [{"id": str(n)}], "edges": []},
            "risk_summary": {"total": 0}}

def test_restore_replace_and_isolation(db):
    assert workspace.restore("a") is None
    first = workspace.make_entry(sample(), "a.json", "project")
    workspace.remember("a", sample(), first)
    assert workspace.restore("a") == sample()
    assert workspace.restore("b") is None
    workspace.remember("b", sample(2), workspace.make_entry(sample(2), "b.json"))
    second = workspace.make_entry(sample(3), "candidate.json", "project")
    workspace.remember("a", sample(3), second)
    assert workspace.restore("a") == sample(3)
    assert workspace.restore("b") == sample(2)
    assert [e["id"] for e in account_service.get_history("a")] == [second["id"],first["id"]]
    assert db.workspace_results.files.count_documents({"account_id": "a"}) == 1
    account_service.save_history("a", [])
    assert workspace.restore("a") == sample(3)

def test_manual_scan_survives_new_client_and_candidate_does_not_replace(db, monkeypatch):
    monkeypatch.setattr(account_service, "get_account", lambda token:
                        {"id": token, "name": "Test", "email": "test@example.com"} if token else None)
    async def fake_scan(path):
        graph = nx.DiGraph()
        graph.add_node("<root>", name="<root>", version="", scope=set())
        return SimpleNamespace(status="complete", vulnerabilities={}, errors={}, graph=graph)
    monkeypatch.setattr("app.main.run_scan", fake_scan)
    def client(account=None):
        c = TestClient(app, headers={"Origin": "http://localhost:5173"})
        if account:
            c.cookies.set(account_service.COOKIE, account)
        return c
    lock = {"name": "demo", "lockfileVersion": 3, "packages": {"": {"name": "demo", "version": "1.0.0"}}}
    files = {"lockfile": ("package-lock.json", json.dumps(lock), "application/json")}
    r = client("a").post("/api/scan", files=files)
    assert r.status_code == 200, r.text
    entry = r.json()["workspace_entry"]
    assert entry["project"] == "demo"
    restored = client("a").get("/api/auth/workspace")
    assert restored.status_code == 200
    assert restored.json() == {k:v for k,v in r.json().items() if k != "workspace_entry"}
    assert client("a").get("/api/auth/history?account_id=a").json()[0]["id"] == entry["id"]
    assert client("b").get("/api/auth/workspace").json() is None
    assert client().get("/api/auth/workspace").status_code == 401
    assert client("a").post("/api/scan", files=files, data={"remember": "false"}).status_code == 200
    assert client("a").get("/api/auth/workspace").json() == restored.json()

def test_open_github_scan_is_account_scoped(db, monkeypatch):
    from app.services import storage
    monkeypatch.setattr(account_service, "get_account", lambda token:
                        {"id": token, "name": "Test", "email": "test@example.com"} if token else None)
    connection = account_service.github_storage_id("a", "github123")
    monkeypatch.setattr(storage, "get_user", lambda key: {"id": key, "access_token": "mock"} if key == connection else None)
    metadata = {"id": "repo-scan", "full_name": "owner/demo", "lockfile_path": "package-lock.json",
                "branch": "main", "started_at": "2026-01-01T00:00:00Z"}
    monkeypatch.setattr(storage, "get_scan", lambda key, scan: metadata if key == connection and scan == "repo-scan" else None)
    monkeypatch.setattr(storage, "get_scan_result", lambda key, scan: sample(42) if key == connection and scan == "repo-scan" else None)
    headers = {"Origin": "http://localhost:5173", "X-DepGuard-GitHub-Connection": connection}
    a = TestClient(app, headers=headers)
    a.cookies.set(account_service.COOKIE, "a")
    b = TestClient(app, headers=headers)
    b.cookies.set(account_service.COOKIE, "b")
    assert b.post("/api/github/scans/repo-scan/open").status_code == 404
    opened = a.post("/api/github/scans/repo-scan/open")
    assert opened.status_code == 200, opened.text
    assert a.get("/api/auth/workspace").json()["workspace_id"] == "repo-scan"
    assert b.get("/api/auth/workspace").json() is None
    assert account_service.get_history("a")[0]["id"] == "repo-scan"
