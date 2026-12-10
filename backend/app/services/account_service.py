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
           'password_hash': hash_password(password), 'created_at': datetime.now(timezone.utc)}
    get_db().accounts.insert_one(row)
    return public(row)


def authenticate(email, password):
    row = get_db().accounts.find_one({'email': email.strip().lower()})
    encoded = row['password_hash'] if row else '00'*16 + ':' + '00'*32
    valid = verify_password(password, encoded)
    return public(row) if row and valid else None


def create_session(account_id):
    token = secrets.token_urlsafe(32)
    get_db().account_sessions.insert_one({'_id': digest(token), 'account_id': account_id,
        'expires': datetime.now(timezone.utc) + timedelta(seconds=TTL)})
    return token


def get_account(token):
    if not token or len(token)>128:
        return None
    db = get_db()
    session = db.account_sessions.find_one({'_id': digest(token), 'expires': {'$gt': datetime.now(timezone.utc)}})
    row = db.accounts.find_one({'_id': session['account_id']}) if session else None
    return public(row) if row else None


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


def link_github(account_id, github_id):
    coll = get_db().github_links
    try:
        coll.insert_one({'_id': account_id, 'github_id': github_id})
        return True
    except DuplicateKeyError:
        return owns_github(account_id, github_id)


def owns_github(account_id, github_id):
    return get_db().github_links.find_one({'_id': account_id, 'github_id': github_id}) is not None


def get_history(account_id):
    row = get_db().account_history.find_one({'_id': account_id})
    return row['entries'] if row else []


def save_history(account_id, entries):
    get_db().account_history.update_one({'_id': account_id}, {'$set': {'entries': entries,
        'updated_at': datetime.now(timezone.utc)}}, upsert=True)

