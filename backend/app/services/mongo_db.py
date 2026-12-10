"""Shared MongoDB connection and indexes for DepGuard."""
from threading import RLock
from pymongo import MongoClient
from ..config import settings

_lock = RLock()
_client = None
_database = None


def init_db():
    global _client, _database
    with _lock:
        if _database is not None:
            return _database
        if not settings.mongodb_uri:
            raise RuntimeError('Set MONGODB_URI in the project .env file.')
        client = MongoClient(settings.mongodb_uri, serverSelectionTimeoutMS=10000, tz_aware=True)
        try:
            client.admin.command('ping')
            db = client[settings.mongodb_database]
            db.accounts.create_index('email', unique=True)
            db.account_sessions.create_index('expires', expireAfterSeconds=0)
            db.account_sessions.create_index('account_id')
            # Keep the original ownership index for legacy GitHub data.
            db.github_links.create_index('github_id', unique=True)
            db.github_bindings.create_index('account_id')
            db.github_oauth_states.create_index('expires', expireAfterSeconds=0)
            db.email_challenges.create_index('expires', expireAfterSeconds=0)
            db.auth_attempts.create_index('expires', expireAfterSeconds=0)
            db.github_sessions.create_index('expires_at', expireAfterSeconds=0)
            db.github_sessions.create_index('user_id')
            db.repositories.create_index([('user_id', 1), ('full_name', 1)], unique=True)
            db.repositories.create_index([('full_name', 1), ('auto_scan', 1)])
            db.scans.create_index([('status', 1), ('heartbeat_at', 1)])
            db.scans.create_index([('user_id', 1), ('full_name', 1), ('started_at', -1)])
            db.scans.create_index([('user_id', 1), ('full_name', 1), ('lockfile_path', 1), ('commit_sha', 1)])
        except Exception:
            client.close()
            raise
        _client, _database = client, db
        return db


def get_db():
    return init_db()


def close_db():
    global _client, _database
    with _lock:
        if _client is not None:
            _client.close()
        _client = _database = None