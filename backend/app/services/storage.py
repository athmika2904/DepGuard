"""MongoDB persistence for GitHub integration; preserves existing storage API."""
from __future__ import annotations
import hashlib
import json
import secrets
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from gridfs import GridFS
from .mongo_db import get_db, init_db
from .token_cipher import cipher, encrypt_token, decrypt_token


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def _session_key(token):
    return hashlib.sha256(token.encode()).hexdigest()


def migrate_github_tokens():
    """Idempotent migration. Stop old application versions before running it.

    Validate existing ciphertext before modifying plaintext records. Atomic
    compare-and-set updates avoid overwriting a simultaneous reauthorization.
    """
    cipher()  # fail closed before accepting requests if key is absent/invalid
    collection = get_db().github_users
    for row in collection.find({'access_token_encrypted': {'$type': 'string'}},
                               {'access_token_encrypted': 1}):
        decrypt_token(row['access_token_encrypted'])
    count = 0
    for row in collection.find({'access_token': {'$type': 'string', '$ne': ''}},
                               {'access_token': 1, 'access_token_encrypted': 1}):
        original = row['access_token']
        if row.get('access_token_encrypted'):
            # Do not silently choose between conflicting credentials.
            if decrypt_token(row['access_token_encrypted']) != original:
                raise RuntimeError('Conflicting GitHub credential fields; restore a consistent backup.')
            encrypted = row['access_token_encrypted']
        else:
            encrypted = encrypt_token(original)
        result = collection.update_one(
            {'_id': row['_id'], 'access_token': original,
             'access_token_encrypted': row.get('access_token_encrypted')},
            {'$set': {'access_token_encrypted': encrypted}, '$unset': {'access_token': ''}})
        count += result.modified_count
    collection.update_many({'access_token': {'$in': [None, '']}, 'access_token_encrypted': {'$exists': False}},
                           {'$unset': {'access_token': ''}})
    return count


def upsert_user(user_id, login, name, avatar_url, access_token):
    get_db().github_users.update_one({'_id': user_id}, {'$set': {'login': login, 'name': name,
        'avatar_url': avatar_url, 'access_token_encrypted': encrypt_token(access_token)},
        '$unset': {'access_token': ''}, '$setOnInsert': {'created_at': now_iso()}}, upsert=True)


def get_user(user_id):
    row = get_db().github_users.find_one({'_id': user_id})
    if not row or not row.get('access_token_encrypted'):
        return None
    return {'id': row['_id'], **{k: row.get(k) for k in ('login','name','avatar_url')},
            'access_token': decrypt_token(row['access_token_encrypted'])}


def has_other_hook_subscriber(user_id, full_name, hook_id):
    return get_db().repositories.find_one({'user_id': {'$ne': user_id}, 'full_name': full_name,
        'webhook_id': hook_id, 'auto_scan': True}, {'_id': 1}) is not None


def create_session(user_id, ttl_days):
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    get_db().github_sessions.insert_one({'_id': _session_key(token), 'user_id': user_id,
        'created_at': now, 'expires_at': now+timedelta(days=ttl_days)})
    return token


def get_session_user(session_id):
    if not session_id or len(session_id)>128:
        return None
    db = get_db()
    session = db.github_sessions.find_one({'_id': _session_key(session_id), 'expires_at': {'$gt': datetime.now(timezone.utc)}})
    return get_user(session['user_id']) if session else None


def delete_session(session_id):
    get_db().github_sessions.delete_one({'_id': _session_key(session_id)})


def disconnect_user(user_id):
    db = get_db()
    db.github_users.update_one({'_id': user_id}, {'$unset': {'access_token': '', 'access_token_encrypted': ''}})
    db.github_sessions.delete_many({'user_id': user_id})
    db.repositories.update_many({'user_id': user_id}, {'$set': {'auto_scan': False, 'webhook_id': None}})


def _repo_query(user_id, full_name):
    return {'user_id': user_id, 'full_name': full_name}


def upsert_repository(user_id, full_name, branch, lockfile_path, private, html_url):
    get_db().repositories.update_one(_repo_query(user_id, full_name), {'$set': {'branch': branch,
        'lockfile_path': lockfile_path, 'private': bool(private), 'html_url': html_url},
        '$setOnInsert': {'created_at': now_iso(), 'auto_scan': False, 'webhook_id': None}}, upsert=True)


def _repo_dict(row):
    return {k: row.get(k) for k in ('user_id','full_name','branch','lockfile_path','private','html_url','webhook_id','auto_scan')}


def get_repository(user_id, full_name):
    row = get_db().repositories.find_one(_repo_query(user_id, full_name))
    return _repo_dict(row) if row else None


def _scan_dict(row):
    return {'id': row['_id'], **{k: row.get(k) for k in ('full_name','branch','lockfile_path','commit_sha',
        'trigger','status','error','started_at','finished_at','dependency_count','risk_summary','contextual_summary')}}


def list_repositories(user_id):
    db = get_db()
    result = []
    for row in db.repositories.find({'user_id': user_id}).sort('full_name', 1):
        repo = _repo_dict(row)
        query = _repo_query(user_id, repo['full_name'])
        latest = db.scans.find_one(query, sort=[('started_at', -1)])
        completed = db.scans.find_one({**query, 'status': {'$in': ['complete','partial']}}, sort=[('started_at', -1)])
        repo['latest_scan'] = _scan_dict(latest) if latest else None
        repo['last_completed_scan'] = _scan_dict(completed) if completed else None
        result.append(repo)
    return result


def set_auto_scan(user_id, full_name, enabled, webhook_id):
    get_db().repositories.update_one(_repo_query(user_id, full_name), {'$set': {'auto_scan': bool(enabled), 'webhook_id': webhook_id}})


def find_auto_scan_repositories(full_name):
    db = get_db()
    result = []
    for row in db.repositories.find({'full_name': full_name, 'auto_scan': True}):
        user = get_user(row['user_id'])
        if user:
            result.append({**_repo_dict(row), 'access_token': user['access_token']})
    return result


def delete_repository(user_id, full_name):
    db = get_db()
    query = _repo_query(user_id, full_name)
    db.repositories.delete_one(query)
    for row in db.scans.find(query, {'result_id': 1}):
        db.scans.delete_one({'_id': row['_id'], 'user_id': user_id})
        if row.get('result_id'):
            GridFS(db, collection='scan_results').delete(row['result_id'])


def create_scan(user_id, full_name, branch, lockfile_path, trigger, commit_sha=None):
    scan_id = uuid.uuid4().hex
    get_db().scans.insert_one({'_id': scan_id, 'user_id': user_id, 'full_name': full_name,
        'branch': branch, 'lockfile_path': lockfile_path, 'trigger': trigger, 'commit_sha': commit_sha,
        'status': 'running', 'started_at': now_iso(), 'heartbeat_at': datetime.now(timezone.utc)})
    return scan_id


def update_scan_commit(scan_id, commit_sha):
    get_db().scans.update_one({'_id': scan_id}, {'$set': {'commit_sha': commit_sha}})


def finish_scan(scan_id, status, error, dependency_count, risk_summary, contextual_summary, result):
    db = get_db()
    fs = GridFS(db, collection='scan_results')
    blob = zlib.compress(json.dumps(result).encode('utf-8'), level=6)
    result_id = fs.put(blob, filename=scan_id+'.json.zlib')
    try:
        updated = db.scans.update_one({'_id': scan_id, 'status': 'running'}, {'$set': {'status': status,
            'error': error, 'finished_at': now_iso(), 'dependency_count': dependency_count,
            'risk_summary': risk_summary, 'contextual_summary': contextual_summary, 'result_id': result_id}})
    except Exception:
        # Do not delete on an ambiguous network failure: the update may have committed.
        raise
    if not updated.matched_count:
        fs.delete(result_id)


def fail_scan(scan_id, error):
    get_db().scans.update_one({'_id': scan_id, 'status': 'running'}, {'$set': {'status': 'failed', 'error': error, 'finished_at': now_iso()}})


SCAN_LEASE_SECONDS = 600


def heartbeat_scan(scan_id):
    return bool(get_db().scans.update_one({'_id': scan_id, 'status': 'running'},
        {'$set': {'heartbeat_at': datetime.now(timezone.utc)}}).matched_count)


def fail_interrupted_scans():
    """Recover only expired leases; a second worker must not kill live scans."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=SCAN_LEASE_SECONDS)
    return get_db().scans.update_many({'status': 'running', '$or': [
        {'heartbeat_at': {'$lt': cutoff}},
        {'heartbeat_at': {'$exists': False}, 'started_at': {'$lt': cutoff.isoformat()}}
    ]}, {'$set': {'status': 'failed', 'finished_at': now_iso(),
                  'error': 'Scan stopped reporting progress and its recovery lease expired.'}}).modified_count


def get_scan(user_id, scan_id):
    row = get_db().scans.find_one({'_id': scan_id, 'user_id': user_id})
    return _scan_dict(row) if row else None


def get_scan_result(user_id, scan_id):
    db = get_db()
    row = db.scans.find_one({'_id': scan_id, 'user_id': user_id})
    if not row or not row.get('result_id'):
        return None
    return json.loads(zlib.decompress(GridFS(db, collection='scan_results').get(row['result_id']).read()))


def list_scans(user_id, full_name, limit=50):
    return [_scan_dict(row) for row in get_db().scans.find(_repo_query(user_id, full_name)).sort('started_at', -1).limit(max(1, limit))]


def has_active_or_done_scan_for_commit(user_id, full_name, lockfile_path, commit_sha):
    return get_db().scans.find_one({**_repo_query(user_id, full_name), 'lockfile_path': lockfile_path,
        'commit_sha': commit_sha, 'status': {'$ne': 'failed'}}, {'_id': 1}) is not None


def has_running_scan(user_id, full_name):
    row = get_db().scans.find_one({**_repo_query(user_id, full_name), 'status': 'running'}, {'_id': 1})
    return row['_id'] if row else None




