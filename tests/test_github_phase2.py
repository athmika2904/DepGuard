import hashlib
import hmac
import json
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "backend"),
)

import networkx as nx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.main import app
from app.services import github_client as gh
from app.services import storage, account_service as accounts, mongo_db
from cryptography.fernet import Fernet
import os
import uuid

WEBHOOK_SECRET = "test-secret"
LOCKFILE = {
    "name": "demo",
    "lockfileVersion": 3,
    "packages": {"": {"name": "demo", "version": "1.0.0"}},
}


@pytest.fixture()
def client(monkeypatch):
    uri = os.environ.get('MONGODB_TEST_URI')
    if not uri:
        pytest.skip('Set MONGODB_TEST_URI to a disposable MongoDB deployment.')
    mongo_db.close_db()
    monkeypatch.setattr(settings, 'mongodb_uri', uri)
    monkeypatch.setattr(settings, 'mongodb_database', 'depguard_test_' + uuid.uuid4().hex)
    monkeypatch.setattr(settings, 'github_token_encryption_key', Fernet.generate_key().decode())
    monkeypatch.setattr(settings, 'session_cookie_secure', False)
    monkeypatch.setattr(settings, 'frontend_url', 'http://localhost:5173')
    db = mongo_db.init_db()

    monkeypatch.setattr(settings, "github_client_id", "id")
    monkeypatch.setattr(settings, "github_client_secret", "secret")
    monkeypatch.setattr(settings, "github_webhook_secret", WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "public_base_url", "https://example.test")

    async def fake_get_repository(token, full_name):
        return {
            "default_branch": "main",
            "private": False,
            "html_url": f"https://github.com/{full_name}",
        }

    async def fake_head(token, full_name, branch):
        return "a" * 40

    async def fake_fetch(token, full_name, ref, path):
        return LOCKFILE

    async def fake_run_scan(path):
        graph = nx.DiGraph()
        graph.add_node("<root>", name="<root>", version="", scope=set())
        graph.add_node(
            "node_modules/x", name="x", version="1.0.0", scope={"prod"}
        )
        return SimpleNamespace(
            status="complete", vulnerabilities={}, errors={}, graph=graph
        )

    monkeypatch.setattr(gh, "get_repository", fake_get_repository)
    monkeypatch.setattr(gh, "get_branch_head_sha", fake_head)
    monkeypatch.setattr(gh, "fetch_lockfile", fake_fetch)
    monkeypatch.setattr("app.routers.github.run_scan", fake_run_scan)

    try:
        yield TestClient(app, headers={'Origin':'http://localhost:5173'})
    finally:
        db.client.drop_database(db.name)
        mongo_db.close_db()


def login(client, user_id=1, login_name="alice"):
    email = f'{login_name}@example.com'
    existing = accounts.find_email(email)
    user = {'id': existing['_id']} if existing else accounts.register(login_name, email, 'a-long-test-password')
    connection = accounts.github_storage_id(user['id'], user_id)
    storage.upsert_user(connection, login_name, None, None, 'token')
    client.cookies.set(accounts.COOKIE, accounts.create_session(user['id'], 0))
    client.cookies.set('depguard_session', storage.create_session(connection, 1))
    client.headers['X-DepGuard-GitHub-Connection'] = str(connection)
    return connection


def signed(body: bytes) -> dict:
    digest = hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return {"X-Hub-Signature-256": f"sha256={digest}", "X-GitHub-Event": "push", "X-GitHub-Hook-ID": "99"}


def test_requires_login(client):
    assert client.get("/api/github/repositories").status_code == 401
    assert client.get("/api/github/status").status_code == 401


def test_scan_repository_end_to_end(client):
    login(client)

    response = client.post(
        "/api/github/scan", json={"full_name": "alice/app"}
    )
    assert response.status_code == 202

    # Background task has finished by the time TestClient returns.
    repos = client.get("/api/github/repositories").json()
    assert len(repos) == 1

    scan = repos[0]["latest_scan"]
    assert scan["status"] == "complete"
    assert scan["commit_sha"] == "a" * 40
    assert scan["dependency_count"] == 1  # root node is not counted

    result = client.get(f"/api/github/scans/{scan['id']}/result").json()
    assert result["status"] == "complete"

    rescan = client.post(f"/api/github/scans/{scan['id']}/rescan")
    assert rescan.status_code == 202
    assert len(client.get("/api/github/scans",
                          params={"full_name": "alice/app"}).json()) == 2


def test_invalid_repository_name(client):
    login(client)
    response = client.post("/api/github/scan", json={"full_name": "bad name"})
    assert response.status_code == 400


def test_other_user_cannot_read_scan(client):
    login(client, 1, "alice")
    client.post("/api/github/scan", json={"full_name": "alice/app"})
    scan_id = client.get("/api/github/repositories").json()[0]["latest_scan"]["id"]

    login(client, 2, "bob")
    assert client.get(f"/api/github/scans/{scan_id}").status_code == 404


def test_webhook_rejects_bad_signature(client):
    response = client.post(
        "/api/github/webhook",
        content=b"{}",
        headers={"X-Hub-Signature-256": "sha256=bad", "X-GitHub-Event": "push"},
    )
    assert response.status_code == 401


def test_webhook_triggers_scan_only_when_lockfile_changes(client):
    connection = login(client)
    client.post("/api/github/scan", json={"full_name": "alice/app"})
    storage.set_auto_scan(connection, "alice/app", True, 99)

    def push(modified, after):
        body = json.dumps(
            {
                "ref": "refs/heads/main",
                "after": after,
                "repository": {"full_name": "alice/app"},
                "commits": [{"added": [], "modified": modified}],
            }
        ).encode()
        return client.post(
            "/api/github/webhook", content=body, headers=signed(body)
        )

    assert push(["README.md"], "b" * 40).json()["scans_started"] == 0
    assert push(["package-lock.json"], "c" * 40).json()["scans_started"] == 1
    # Same commit delivered twice is not scanned twice.
    assert push(["package-lock.json"], "c" * 40).json()["scans_started"] == 0

    scans = client.get("/api/github/scans",
                       params={"full_name": "alice/app"}).json()
    assert any(s["trigger"] == "webhook" and s["commit_sha"] == "c" * 40
               for s in scans)