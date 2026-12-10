"""DepGuard accounts and user-scoped history backed by MongoDB."""
import hashlib
import hmac
import secrets
import time
from datetime import datetime, timedelta, timezone
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError
from .mongo_db import get_db

COOKIE = 'depguard_account'
TTL = 7 * 24 * 3600
ITERATIONS = 600_000


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    value = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, ITERATIONS)
    return f'{salt.hex()}:{value.hex()}'


def verify_password(password, encoded):
    salt = bytes.fromhex(encoded.split(':')[0])
    return hmac.compare_digest(hash_password(password, salt), encoded)


def public(row):
    return {'id': row['_id'], 'email': row['email'], 'name': row['name']}


def register(name, email, password):
    row = {'_id': secrets.token_hex(16), 'email': email.strip().lower(), 'name': name,
           'password_hash': hash_password(password), 'email_verified': True, 'session_version': 0, 'created_at': datetime.now(timezone.utc)}
    get_db().accounts.insert_one(row)
    return public(row)


def authenticate(email, password):
    row = get_db().accounts.find_one({'email': email.strip().lower()})
    encoded = row['password_hash'] if row else '00'*16 + ':' + '00'*32
    valid = verify_password(password, encoded)
    return {**public(row), 'email_verified': row.get('email_verified') is True, 'session_version': row.get('session_version', 0), 'password_hash': row['password_hash']} if row and valid else None


def create_session(account_id, session_version):
    token = secrets.token_urlsafe(32)
    get_db().account_sessions.insert_one({'_id': digest(token), 'account_id': account_id,
        'session_version': session_version, 'expires': datetime.now(timezone.utc) + timedelta(seconds=TTL)})
    return token


def get_account(token):
    if not token or len(token)>128:
        return None
    db = get_db()
    session = db.account_sessions.find_one({'_id': digest(token), 'expires': {'$gt': datetime.now(timezone.utc)}})
    row = db.accounts.find_one({'_id': session['account_id']}) if session else None
    return public(row) if row and row.get('email_verified') is True and session.get('session_version', 0) == row.get('session_version', 0) else None


def revoke(token):
    if token:
        get_db().account_sessions.delete_one({'_id': digest(token)})


def allow_attempt(bucket, limit=10, window=300):
    # Atomic fixed-window counter, shared across application processes.
    slot = int(time.time()) // window
    key = digest(f'{bucket}:{window}:{slot}')
    coll = get_db().auth_attempts
    expiry = datetime.fromtimestamp((slot+2)*window, timezone.utc)
    try:
        row = coll.find_one_and_update({'_id': key}, {'$inc': {'count': 1},
            '$setOnInsert': {'expires': expiry}}, upsert=True, return_document=ReturnDocument.AFTER)
    except DuplicateKeyError:
        row = coll.find_one_and_update({'_id': key}, {'$inc': {'count': 1}}, return_document=ReturnDocument.AFTER)
    return bool(row and row['count'] <= limit)


def github_storage_id(account_id, github_id):
    """Legacy data remains with its original owner; new connections have private keys."""
    db = get_db()
    if db.github_links.find_one({'_id': account_id, 'github_id': github_id}):
        return github_id
    key = f'account:{account_id}:github:{github_id}'
    db.github_bindings.update_one({'_id': key}, {'$setOnInsert': {
        'account_id': account_id, 'github_id': github_id}}, upsert=True)
    return key


def owns_github(account_id, storage_id):
    db = get_db()
    if isinstance(storage_id, str) and storage_id.startswith('account:'):
        return db.github_bindings.find_one({'_id': storage_id, 'account_id': account_id}) is not None
    return db.github_links.find_one({'_id': account_id, 'github_id': storage_id}) is not None


def github_connection_ids(account_id):
    """Only IDs explicitly owned by this account, including the legacy binding."""
    db = get_db()
    ids = [row['_id'] for row in db.github_bindings.find({'account_id': account_id})]
    old = db.github_links.find_one({'_id': account_id})
    if old and old['github_id'] not in ids:
        ids.append(old['github_id'])
    return ids


def challenge_key(purpose, email):
    return digest(purpose + ':' + email)


def issue_code(purpose, email):
    code = secrets.token_urlsafe(18)
    get_db().email_challenges.replace_one({'_id': challenge_key(purpose, email)}, {
        '_id': challenge_key(purpose, email), 'code_hash': digest(code),
        'expires': datetime.now(timezone.utc) + timedelta(minutes=15)}, upsert=True)
    return code


def discard_code(purpose, email, code):
    get_db().email_challenges.delete_one({'_id': challenge_key(purpose, email), 'code_hash': digest(code)})


def consume_code(purpose, email, code):
    return get_db().email_challenges.find_one_and_delete({
        '_id': challenge_key(purpose, email), 'code_hash': digest(code),
        'expires': {'$gt': datetime.now(timezone.utc)}}) is not None


def find_email(email):
    return get_db().accounts.find_one({'email': email})


def verify_legacy(user):
    # Existing accounts must demonstrate BOTH their password and mailbox access.
    row = get_db().accounts.find_one_and_update({'_id': user['id'],
        'password_hash': user['password_hash'], 'email_verified': {'$ne': True}},
        {'$set': {'email_verified': True}, '$inc': {'session_version': 1}},
        return_document=ReturnDocument.AFTER)
    return {**public(row), 'session_version': row['session_version']} if row else None


def reset_password(email, password, expected_hash):
    # Atomic password replacement and session invalidation. Even a session created
    # concurrently using the previous password carries the old session version.
    db = get_db()
    row = db.accounts.find_one_and_update({'email': email, 'email_verified': True,
        'password_hash': expected_hash}, {'$set': {'password_hash': hash_password(password)},
        '$inc': {'session_version': 1}}, return_document=ReturnDocument.AFTER)
    if not row:
        return False
    # Do not delete a concurrently created session for the new password.
    db.account_sessions.delete_many({'account_id': row['_id'],
        'session_version': {'$ne': row['session_version']}})
    return True


def get_history(account_id):
    row = get_db().account_history.find_one({'_id': account_id})
    return row['entries'] if row else []


def save_history(account_id, entries):
    get_db().account_history.update_one({'_id': account_id}, {'$set': {'entries': entries,
        'updated_at': datetime.now(timezone.utc)}}, upsert=True)


