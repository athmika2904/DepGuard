"""Integration tests. Use ONLY a disposable MongoDB deployment via MONGODB_TEST_URI."""
import os
import uuid
from datetime import datetime, timezone
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from app.main import app
from app.config import settings
from app.services import account_service as accounts, mongo_db, storage, mail_service

ORIGIN = {'Origin': 'http://localhost:5173'}
PASSWORD = 'a-long-test-password'
NEW_PASSWORD = 'a-different-long-password'

@pytest.fixture(autouse=True)
def temporary_db(monkeypatch):
    uri = os.environ.get('MONGODB_TEST_URI')
    if not uri:
        pytest.skip('Set MONGODB_TEST_URI to a disposable MongoDB deployment.')
    mongo_db.close_db()
    monkeypatch.setattr(settings, 'mongodb_uri', uri)
    monkeypatch.setattr(settings, 'github_token_encryption_key', Fernet.generate_key().decode())
    monkeypatch.setattr(settings, 'mongodb_database', 'depguard_test_' + uuid.uuid4().hex)
    monkeypatch.setattr(settings, 'session_cookie_secure', False)
    monkeypatch.setattr(settings, 'frontend_url', 'http://localhost:5173')
    db = mongo_db.init_db()
    try:
        yield
    finally:
        db.client.drop_database(db.name)
        mongo_db.close_db()

@pytest.fixture
def outbox(monkeypatch):
    messages = {}
    monkeypatch.setattr(mail_service, 'configured', lambda: True)
    monkeypatch.setattr(mail_service, 'send_code', lambda email, code, purpose: messages.update({(email, purpose): code}))
    return messages

def post(client, path, data):
    return client.post('/api/auth/' + path, json=data, headers=ORIGIN)

def send(client, email, purpose, outbox):
    r = post(client, 'send-code', {'email': email, 'purpose': purpose})
    assert r.status_code == 200, r.text
    return outbox[(email, purpose)]

def register(client, email, outbox):
    code = send(client, email, 'signup', outbox)
    r = post(client, 'register', {'name': 'Test User', 'email': email, 'password': PASSWORD, 'code': code})
    assert r.status_code == 201, r.text
    return r.json()

def test_verification_required_and_expiry(outbox):
    c = TestClient(app)
    email = 'one@example.com'
    body = {'name':'Test User','email':email,'password':PASSWORD,'code':'incorrect-code-with-enough-length'}
    assert post(c, 'register', body).status_code == 400
    assert accounts.find_email(email) is None
    code = send(c, email, 'signup', outbox)
    mongo_db.get_db().email_challenges.update_one({'_id':accounts.challenge_key('signup', email)}, {'$set':{'expires':datetime(2000,1,1,tzinfo=timezone.utc)}})
    assert post(c, 'register', {**body, 'code':code}).status_code == 400
    code = send(c, email, 'signup', outbox)
    r = post(c, 'register', {**body, 'code':code})
    assert r.status_code == 201
    assert accounts.find_email(email)['email_verified'] is True
    assert c.get('/api/auth/me').json() == r.json()
    assert post(c, 'register', {**body, 'code':code}).status_code == 400
    assert post(c, 'logout', {}).status_code == 200
    assert c.get('/api/auth/me').status_code == 401


def test_recovery_revokes_sessions_and_rejects_replay(outbox):
    c, other = TestClient(app), TestClient(app)
    email = 'reset@example.com'
    register(c, email, outbox)
    assert post(other, 'login', {'email':email,'password':PASSWORD}).status_code == 200
    code = send(c, email, 'reset', outbox)
    body = {'email':email,'password':NEW_PASSWORD,'code':code}
    assert post(c, 'reset-password', body).status_code == 200
    assert other.get('/api/auth/me').status_code == 401
    assert post(c, 'reset-password', body).status_code == 400
    assert post(c, 'login', {'email':email,'password':PASSWORD}).status_code == 401
    assert post(c, 'login', {'email':email,'password':NEW_PASSWORD}).status_code == 200
    assert NEW_PASSWORD not in accounts.find_email(email)['password_hash']


def test_legacy_account_verifies_password_and_email(outbox):
    c = TestClient(app)
    email = 'legacy@example.com'
    db = mongo_db.get_db()
    db.accounts.insert_one({'_id':'legacy-user','email':email,'name':'Legacy','password_hash':accounts.hash_password(PASSWORD)})
    assert post(c, 'login', {'email':email,'password':PASSWORD}).json()['detail'] == 'EMAIL_VERIFICATION_REQUIRED'
    assert post(c, 'send-code', {'email':email,'purpose':'reset'}).status_code == 200
    assert (email,'reset') not in outbox
    code = send(c, email, 'verify', outbox)
    assert post(c, 'verify-existing', {'email':email,'password':'wrong','code':code}).status_code == 400
    assert post(c, 'verify-existing', {'email':email,'password':PASSWORD,'code':code}).status_code == 200
    assert c.get('/api/auth/me').json()['id'] == 'legacy-user'


def test_github_and_history_isolation(outbox):
    a, b = TestClient(app), TestClient(app)
    one, two = register(a,'a@example.com',outbox), register(b,'b@example.com',outbox)
    db = mongo_db.get_db()
    db.github_links.insert_one({'_id':one['id'],'github_id':123})
    old = accounts.github_storage_id(one['id'],123)
    new = accounts.github_storage_id(two['id'],123)
    alternate = accounts.github_storage_id(one['id'],456)
    assert old == 123 and new != old and alternate != new
    assert accounts.owns_github(one['id'],old)
    assert accounts.owns_github(two['id'],new)
    assert not accounts.owns_github(two['id'],old)
    assert not accounts.owns_github(one['id'],new)
    assert accounts.owns_github(one['id'],alternate)
    storage.upsert_user(old,'same-github',None,None,'legacy-token')
    storage.upsert_user(new,'same-github',None,None,'new-token')
    storage.upsert_repository(old,'example/app','main','package-lock.json',True,None)
    scan = storage.create_scan(old,'example/app','main','package-lock.json','manual','abc')
    storage.finish_scan(scan,'complete',None,3,{'high':1},{'high':1},{'findings':[1,2,3]})
    assert storage.get_scan_result(old,scan)=={'findings':[1,2,3]}
    assert storage.get_scan_result(new,scan) is None
    assert storage.list_repositories(new)==[]
    old_session = storage.create_session(old,1)
    b.cookies.set('depguard_session',old_session)
    assert b.get('/api/github/status').json()['connected'] is False
    a.cookies.set('depguard_session',old_session)
    assert a.get('/api/github/status').json()['connected'] is True
    b.cookies.set('depguard_session',storage.create_session(new,1))
    assert b.get('/api/github/status').json()['connected'] is True
    entry={'id':'1','file_name':'package-lock.json','scanned_at':'2026-12-09','status':'complete','risk_summary':{}}
    assert post(a,'history',{'account_id':one['id'],'entries':[entry]}).status_code==200
    assert b.get('/api/auth/history',params={'account_id':two['id']}).json()==[]
    assert b.get('/api/auth/history',params={'account_id':one['id']}).status_code==409
    assert a.post('/api/auth/logout',json={},headers={'Origin':'https://evil.example'}).status_code==403


def test_many_to_many_oauth_switch_and_disconnect(outbox, monkeypatch):
    from urllib.parse import urlsplit, parse_qs
    from app.services import github_client as gh
    a, b = TestClient(app), TestClient(app)
    one, two = register(a, 'multi-a@example.com', outbox), register(b, 'multi-b@example.com', outbox)
    monkeypatch.setattr(settings, 'github_client_id', 'test-client')
    monkeypatch.setattr(settings, 'github_client_secret', 'test-secret')
    monkeypatch.setattr(settings, 'github_redirect_uri', 'http://localhost:5173/api/github/callback')
    monkeypatch.setattr(settings, 'public_base_url', 'https://test.example')
    monkeypatch.setattr(settings, 'github_webhook_secret', 'test-webhook-secret')
    # Fake the upstream GitHub API only; state, ownership and storage are real.
    async def exchange(code, verifier):
        assert len(verifier) >= 43
        return 'token-' + code
    async def profile(token):
        n = int(token.split('-')[-1])
        return {'id': n, 'login': 'identity'+str(n), 'name': 'Identity', 'avatar_url': None}
    monkeypatch.setattr(gh, 'exchange_code_for_token', exchange)
    monkeypatch.setattr(gh, 'get_authenticated_user', profile)
    async def repos(token):
        return [{'full_name': 'example/repo'+token.split('-')[-1]}]
    monkeypatch.setattr(gh, 'list_accessible_repositories', repos)
    def begin(client):
        r = client.get('/api/github/login', params={'login':'identity123'}, follow_redirects=False)
        assert r.status_code == 307, r.text
        params = parse_qs(urlsplit(r.headers['location']).query)
        assert params['prompt'] == ['select_account']
        assert params['login'] == ['identity123']
        assert params['code_challenge_method'] == ['S256']
        return params['state'][0]
    def connect(client, identity):
        state = begin(client)
        r = client.get('/api/github/callback', params={'code':str(identity),'state':state}, follow_redirects=False)
        assert 'connected=1' in r.headers['location']
        replay = client.get('/api/github/callback', params={'code':str(identity),'state':state}, follow_redirects=False)
        assert 'github_error=' in replay.headers['location']
        return client.get('/api/github/status').json()['active_connection_id']
    ax = connect(a,123)
    ay = connect(a,456)
    bx = connect(b,123)
    assert len({ax,ay,bx}) == 3
    assert {x['connection_id'] for x in a.get('/api/github/status').json()['connections']} == {ax,ay}
    assert {x['connection_id'] for x in b.get('/api/github/status').json()['connections']} == {bx}
    assert 'access_token' not in str(a.get('/api/github/status').json())
    def headers(id):
        return {**ORIGIN, 'X-DepGuard-GitHub-Connection':id}
    def choose(client, id):
        return client.post('/api/github/connections/switch',json={'connection_id':id},headers=ORIGIN)
    assert choose(b,ax).status_code == 404
    assert b.get('/api/github/repos',headers=headers(ax)).status_code == 404
    assert a.get('/api/github/repos').status_code == 409
    assert choose(a,ax).status_code == 200
    assert a.get('/api/github/status').json()['active_connection_id'] == ax
    assert a.get('/api/github/repos',headers=headers(ay)).json()[0]['full_name'] == 'example/repo456'
    assert a.get('/api/github/repos',headers=headers(ax)).json()[0]['full_name'] == 'example/repo123'
    # Scans from the same GitHub identity stay isolated across DepGuard accounts.
    storage.upsert_repository(ax, 'example/shared', 'main', '@mode:all', True, None)
    scan = storage.create_scan(ax,'example/shared','main','@mode:all','manual','abc')
    storage.finish_scan(scan,'complete',None,1,{'total':1},{},{'findings':[]})
    assert a.get('/api/github/scans/'+scan+'/result',headers=headers(ax)).status_code == 200
    assert b.get('/api/github/scans/'+scan+'/result',headers=headers(bx)).status_code == 404
    # Exercise the complete-repository route with two discovered lockfiles.
    from app.services import repository_scan as rs
    async def repo_info(token, name):
        return {'default_branch':'main', 'private':True, 'html_url':'https://github.com/'+name}
    async def head(token, name, branch):
        return 'a'*40
    async def discover(token, name, sha):
        return ['clientpage/package-lock.json','server/package-lock.json']
    async def fetch(token, name, sha, path):
        assert token == 'token-123'
        return {'path':path}
    async def scan_lock(data, scanner):
        return {'status':'complete','risk_summary':{'total':0},'vulnerabilities':{},'errors':{},
                'graph':{'nodes':[{'id':'<root>'},{'id':'node_modules/example','name':'example'}],
                         'edges':[{'source':'<root>','target':'node_modules/example'}]}}
    monkeypatch.setattr(gh,'get_repository',repo_info)
    monkeypatch.setattr(gh,'get_branch_head_sha',head)
    monkeypatch.setattr(gh,'discover_lockfiles',discover)
    monkeypatch.setattr(gh,'fetch_lockfile',fetch)
    monkeypatch.setattr(rs,'scan_lockfile_data',scan_lock)
    result = a.post('/api/github/scan',json={'full_name':'example/complete','branch':'main','mode':'all'},headers=headers(ax))
    assert result.status_code == 202, result.text
    completed = a.get('/api/github/scans/'+result.json()['id']+'/result',headers=headers(ax)).json()
    assert completed['scan_mode'] == 'all'
    assert len(completed['projects']) == 2
    assert len({n['id'] for n in completed['graph']['nodes']}) == 3
    assert b.get('/api/github/scans/'+result.json()['id']+'/result',headers=headers(bx)).status_code == 404
    # Enabling independent hooks must not reuse another connection's URL.
    created_hooks, removed_hooks = [], []
    async def create_hook(token, name, url, secret):
        created_hooks.append(url)
        return 100 + len(created_hooks)
    async def delete_hook(token, name, hook_id):
        removed_hooks.append(hook_id)
    monkeypatch.setattr(gh,'create_or_update_push_webhook',create_hook)
    monkeypatch.setattr(gh,'delete_webhook',delete_hook)
    storage.upsert_repository(bx, 'example/shared','main','@mode:all',True,None)
    for c,key in [(a,ax),(b,bx)]:
        assert c.post('/api/github/autoscan',json={'full_name':'example/shared','enabled':True},headers=headers(key)).status_code == 200
    assert created_hooks[0] != created_hooks[1]
    # An OAuth callback initiated by A cannot be consumed by B.
    state = begin(a)
    assert 'github_error=' in b.get('/api/github/callback',params={'code':'789','state':state},follow_redirects=False).headers['location']
    assert 'connected=1' in a.get('/api/github/callback',params={'code':'789','state':state},follow_redirects=False).headers['location']
    # Disconnect only the chosen identity, leaving history and other users intact.
    assert b.post('/api/github/connections/disconnect',json={'connection_id':ax},headers=ORIGIN).status_code == 404
    assert a.post('/api/github/connections/disconnect',json={'connection_id':ax},headers=ORIGIN).status_code == 200
    assert a.get('/api/github/repos',headers=headers(ax)).status_code == 404
    assert a.get('/api/github/repos',headers=headers(ay)).status_code == 200
    assert b.get('/api/github/repos',headers=headers(bx)).status_code == 200
    assert storage.get_scan_result(ax,scan) == {'findings':[]}
    assert removed_hooks == [101]
    assert storage.get_repository(bx,'example/shared')['auto_scan'] is True
    # Reauthorization reconnects the same key and original saved records.
    assert connect(a,123) == ax
    assert a.get('/api/github/scans/'+scan+'/result',headers=headers(ax)).status_code == 200


def test_legacy_token_migration_and_scan_lease():
    from datetime import timedelta
    db = mongo_db.get_db()
    db.github_users.insert_one({'_id': 'legacy-token-test', 'login': 'legacy', 'access_token': 'old-test-token'})
    assert storage.migrate_github_tokens() == 1
    row = db.github_users.find_one({'_id': 'legacy-token-test'})
    assert 'access_token' not in row
    assert row['access_token_encrypted'] != 'old-test-token'
    assert storage.get_user('legacy-token-test')['access_token'] == 'old-test-token'
    assert storage.migrate_github_tokens() == 0
    storage.upsert_user('legacy-token-test', 'legacy', None, None, 'new-test-token')
    assert storage.get_user('legacy-token-test')['access_token'] == 'new-test-token'
    storage.disconnect_user('legacy-token-test')
    assert storage.get_user('legacy-token-test') is None
    active = storage.create_scan('test', 'example/app', 'main', 'package-lock.json', 'manual')
    stale = storage.create_scan('test', 'example/other', 'main', 'package-lock.json', 'manual')
    db.scans.update_one({'_id': stale}, {'$set': {'heartbeat_at': datetime.now(timezone.utc) - timedelta(hours=1)}})
    assert storage.fail_interrupted_scans() == 1
    assert storage.get_scan('test', active)['status'] == 'running'
    assert storage.get_scan('test', stale)['status'] == 'failed'
    assert storage.heartbeat_scan(active)
    assert not storage.heartbeat_scan(stale)

