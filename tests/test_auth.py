"""Run with PYTHONPATH=backend from the project root."""
from fastapi.testclient import TestClient
from app.main import app
from app.config import settings
from app.services import account_service as accounts
from app.services import storage
import pytest
import os
import uuid
from datetime import datetime, timezone
from app.services import mongo_db

ORIGIN = {'Origin':'http://localhost:5173'}
PASSWORD = 'a-long-test-password'

@pytest.fixture(autouse=True)
def temporary_db(monkeypatch):
    uri = os.environ.get('MONGODB_TEST_URI')
    if not uri:
        pytest.skip('Set MONGODB_TEST_URI to a separate test deployment with database creation permissions.')
    mongo_db.close_db()
    monkeypatch.setattr(settings, 'mongodb_uri', uri)
    monkeypatch.setattr(settings, 'mongodb_database', 'depguard_test_' + uuid.uuid4().hex)
    monkeypatch.setattr(settings, 'session_cookie_secure', False)
    db = mongo_db.init_db()
    try:
        yield
    finally:
        db.client.drop_database(db.name)
        mongo_db.close_db()

def register(client,email):
    r=client.post('/api/auth/register',json={'name':'Test User','email':email,'password':PASSWORD},headers=ORIGIN)
    assert r.status_code==201,r.text
    return r.json()

def test_protection_and_session():
    client=TestClient(app)
    assert client.get('/api/github/status').status_code==401
    assert client.post('/api/research/analyze',json={},headers=ORIGIN).status_code==401
    user=register(client,'one@example.com')
    assert client.get('/api/auth/me').json()==user
    assert client.post('/api/auth/logout',json={},headers={'Origin':'https://evil.example'}).status_code==403
    assert client.post('/api/auth/logout',json={},headers=ORIGIN).status_code==200
    assert client.get('/api/auth/me').status_code==401
    assert client.post('/api/auth/login',json={'email':user['email'],'password':'wrong'},headers=ORIGIN).status_code==401
    assert client.post('/api/auth/login',json={'email':user['email'],'password':PASSWORD},headers=ORIGIN).status_code==200

def test_account_isolation():
    a,b=TestClient(app),TestClient(app)
    one=register(a,'a@example.com'); two=register(b,'b@example.com')
    entry={'id':'1','file_name':'package-lock.json','scanned_at':'2026-12-09','status':'complete','risk_summary':{}}
    assert a.post('/api/auth/history',json={'account_id':one['id'],'entries':[entry]},headers=ORIGIN).status_code==200
    assert a.get('/api/auth/history',params={'account_id':one['id']}).json()==[entry]
    assert b.get('/api/auth/history',params={'account_id':two['id']}).json()==[]
    assert b.get('/api/auth/history',params={'account_id':one['id']}).status_code==409
    assert b.post('/api/auth/history',json={'account_id':one['id'],'entries':[]},headers=ORIGIN).status_code==409
    assert accounts.link_github(one['id'],123)
    assert not accounts.link_github(two['id'],123)
    assert not accounts.link_github(one['id'],456)
    storage.upsert_user(123,'githubuser',None,None,'test-token')
    token=storage.create_session(123,1)
    b.cookies.set('depguard_session',token)
    assert b.get('/api/github/status').json()['connected'] is False
    a.cookies.set('depguard_session',token)
    assert a.get('/api/github/status').json()['connected'] is True

def test_password_storage_and_expiration():
    c=TestClient(app); user=register(c,'password@example.com')
    db = mongo_db.get_db()
    row = db.accounts.find_one({'_id': user['id']})
    assert PASSWORD not in row['password_hash']
    assert accounts.verify_password(PASSWORD, row['password_hash'])
    db.account_sessions.update_many({}, {'$set': {'expires': datetime(2000,1,1,tzinfo=timezone.utc)}})
    assert c.get('/api/auth/me').status_code==401


def test_repository_storage():
    storage.upsert_user(123, 'alice', None, None, 'test-token')
    storage.upsert_repository(123, 'alice/app', 'main', 'package-lock.json', True, None)
    scan = storage.create_scan(123, 'alice/app', 'main', 'package-lock.json', 'manual', 'abc')
    assert storage.has_running_scan(123, 'alice/app') == scan
    storage.finish_scan(scan, 'complete', None, 3, {'high': 1}, {'high': 1}, {'findings': [1,2,3]})
    assert storage.get_scan_result(123, scan) == {'findings': [1,2,3]}
    assert storage.get_scan_result(999, scan) is None
    assert storage.get_scan(999, scan) is None
    assert storage.list_repositories(123)[0]['latest_scan']['id'] == scan
    storage.set_auto_scan(123, 'alice/app', True, 5)
    assert storage.find_auto_scan_repositories('alice/app')[0]['access_token'] == 'test-token'
    storage.delete_repository(123, 'alice/app')
    assert storage.get_scan(123, scan) is None
    assert mongo_db.get_db()['scan_results.files'].count_documents({}) == 0
