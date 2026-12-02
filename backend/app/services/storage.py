"""SQLite persistence for the GitHub integration.

Uses only the standard library, so no extra infrastructure is required.
Stores GitHub users, login sessions, tracked repositories and scan records
(including the full scan result, compressed).
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_lock = threading.RLock()
_conn: sqlite3.Connection | None = None


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY,
    login         TEXT NOT NULL,
    name          TEXT,
    avatar_url    TEXT,
    access_token  TEXT,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repositories (
    user_id        INTEGER NOT NULL,
    full_name      TEXT NOT NULL,
    branch         TEXT NOT NULL,
    lockfile_path  TEXT NOT NULL,
    private        INTEGER NOT NULL DEFAULT 0,
    html_url       TEXT,
    webhook_id     INTEGER,
    auto_scan      INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (user_id, full_name)
);

CREATE TABLE IF NOT EXISTS scans (
    id                TEXT PRIMARY KEY,
    user_id           INTEGER NOT NULL,
    full_name         TEXT NOT NULL,
    branch            TEXT NOT NULL,
    lockfile_path     TEXT NOT NULL,
    commit_sha        TEXT,
    trigger           TEXT NOT NULL,
    status            TEXT NOT NULL,
    error             TEXT,
    started_at        TEXT NOT NULL,
    finished_at       TEXT,
    dependency_count  INTEGER,
    summary_json      TEXT,
    contextual_json   TEXT,
    result_blob       BLOB
);

CREATE INDEX IF NOT EXISTS idx_scans_repo
    ON scans (user_id, full_name, started_at DESC);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Connection management
# ---------------------------------------------------------------------------

def init_db(path: str | None = None) -> sqlite3.Connection:
    """(Re)initialise the database. Pass ':memory:' in tests."""

    global _conn

    with _lock:
        if _conn is not None:
            _conn.close()

        if path is None:
            from ..config import settings

            path = settings.database_path

        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(path, check_same_thread=False)
        conn.row_factory = sqlite3.Row

        if path != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")

        conn.executescript(SCHEMA)
        conn.commit()

        _conn = conn
        return conn


def get_conn() -> sqlite3.Connection:
    with _lock:
        if _conn is None:
            init_db()
        assert _conn is not None
        return _conn


def _execute(sql: str, params: tuple = ()) -> sqlite3.Cursor:
    with _lock:
        conn = get_conn()
        cursor = conn.execute(sql, params)
        conn.commit()
        return cursor


def _query(sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    with _lock:
        return get_conn().execute(sql, params).fetchall()


# ---------------------------------------------------------------------------
# Users and sessions
# ---------------------------------------------------------------------------

def upsert_user(
    user_id: int,
    login: str,
    name: str | None,
    avatar_url: str | None,
    access_token: str,
) -> None:
    _execute(
        """
        INSERT INTO users (id, login, name, avatar_url, access_token, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            login = excluded.login,
            name = excluded.name,
            avatar_url = excluded.avatar_url,
            access_token = excluded.access_token
        """,
        (user_id, login, name, avatar_url, access_token, now_iso()),
    )


def create_session(user_id: int, ttl_days: int) -> str:
    session_id = secrets.token_urlsafe(32)
    created = datetime.now(timezone.utc)

    _execute(
        "INSERT INTO sessions (id, user_id, created_at, expires_at) "
        "VALUES (?, ?, ?, ?)",
        (
            session_id,
            user_id,
            created.isoformat(),
            (created + timedelta(days=ttl_days)).isoformat(),
        ),
    )

    return session_id


def get_session_user(session_id: str) -> dict[str, Any] | None:
    rows = _query(
        """
        SELECT u.id, u.login, u.name, u.avatar_url, u.access_token,
               s.expires_at
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.id = ?
        """,
        (session_id,),
    )

    if not rows:
        return None

    row = rows[0]

    if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
        delete_session(session_id)
        return None

    if not row["access_token"]:
        return None

    return {
        "id": row["id"],
        "login": row["login"],
        "name": row["name"],
        "avatar_url": row["avatar_url"],
        "access_token": row["access_token"],
    }


def delete_session(session_id: str) -> None:
    _execute("DELETE FROM sessions WHERE id = ?", (session_id,))


def disconnect_user(user_id: int) -> None:
    """Forget the user's token and end all of their sessions."""

    _execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    _execute("UPDATE users SET access_token = NULL WHERE id = ?", (user_id,))
    _execute("UPDATE repositories SET auto_scan = 0, webhook_id = NULL "
             "WHERE user_id = ?", (user_id,))


# ---------------------------------------------------------------------------
# Repositories
# ---------------------------------------------------------------------------

def upsert_repository(
    user_id: int,
    full_name: str,
    branch: str,
    lockfile_path: str,
    private: bool,
    html_url: str | None,
) -> None:
    _execute(
        """
        INSERT INTO repositories
            (user_id, full_name, branch, lockfile_path, private, html_url,
             created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(user_id, full_name) DO UPDATE SET
            branch = excluded.branch,
            lockfile_path = excluded.lockfile_path,
            private = excluded.private,
            html_url = excluded.html_url
        """,
        (
            user_id,
            full_name,
            branch,
            lockfile_path,
            int(private),
            html_url,
            now_iso(),
        ),
    )


def _repo_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "user_id": row["user_id"],
        "full_name": row["full_name"],
        "branch": row["branch"],
        "lockfile_path": row["lockfile_path"],
        "private": bool(row["private"]),
        "html_url": row["html_url"],
        "webhook_id": row["webhook_id"],
        "auto_scan": bool(row["auto_scan"]),
    }


def get_repository(user_id: int, full_name: str) -> dict[str, Any] | None:
    rows = _query(
        "SELECT * FROM repositories WHERE user_id = ? AND full_name = ?",
        (user_id, full_name),
    )
    return _repo_dict(rows[0]) if rows else None


def list_repositories(user_id: int) -> list[dict[str, Any]]:
    rows = _query(
        "SELECT * FROM repositories WHERE user_id = ? ORDER BY full_name",
        (user_id,),
    )

    repositories = []

    for row in rows:
        repo = _repo_dict(row)

        latest = _query(
            """
            SELECT * FROM scans
            WHERE user_id = ? AND full_name = ?
            ORDER BY started_at DESC LIMIT 1
            """,
            (user_id, repo["full_name"]),
        )

        completed = _query(
            """
            SELECT * FROM scans
            WHERE user_id = ? AND full_name = ?
              AND status IN ('complete', 'partial')
            ORDER BY started_at DESC LIMIT 1
            """,
            (user_id, repo["full_name"]),
        )

        repo["latest_scan"] = _scan_dict(latest[0]) if latest else None
        repo["last_completed_scan"] = (
            _scan_dict(completed[0]) if completed else None
        )

        repositories.append(repo)

    return repositories


def set_auto_scan(
    user_id: int,
    full_name: str,
    enabled: bool,
    webhook_id: int | None,
) -> None:
    _execute(
        "UPDATE repositories SET auto_scan = ?, webhook_id = ? "
        "WHERE user_id = ? AND full_name = ?",
        (int(enabled), webhook_id, user_id, full_name),
    )


def find_auto_scan_repositories(full_name: str) -> list[dict[str, Any]]:
    """Repositories with auto-rescan enabled, with the owner's token."""

    rows = _query(
        """
        SELECT r.*, u.access_token
        FROM repositories r JOIN users u ON u.id = r.user_id
        WHERE r.full_name = ? AND r.auto_scan = 1
          AND u.access_token IS NOT NULL
        """,
        (full_name,),
    )

    result = []

    for row in rows:
        repo = _repo_dict(row)
        repo["access_token"] = row["access_token"]
        result.append(repo)

    return result


def delete_repository(user_id: int, full_name: str) -> None:
    _execute(
        "DELETE FROM scans WHERE user_id = ? AND full_name = ?",
        (user_id, full_name),
    )
    _execute(
        "DELETE FROM repositories WHERE user_id = ? AND full_name = ?",
        (user_id, full_name),
    )


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------

def _scan_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "full_name": row["full_name"],
        "branch": row["branch"],
        "lockfile_path": row["lockfile_path"],
        "commit_sha": row["commit_sha"],
        "trigger": row["trigger"],
        "status": row["status"],
        "error": row["error"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "dependency_count": row["dependency_count"],
        "risk_summary": (
            json.loads(row["summary_json"]) if row["summary_json"] else None
        ),
        "contextual_summary": (
            json.loads(row["contextual_json"])
            if row["contextual_json"]
            else None
        ),
    }


def create_scan(
    user_id: int,
    full_name: str,
    branch: str,
    lockfile_path: str,
    trigger: str,
    commit_sha: str | None = None,
) -> str:
    scan_id = uuid.uuid4().hex

    _execute(
        """
        INSERT INTO scans
            (id, user_id, full_name, branch, lockfile_path, commit_sha,
             trigger, status, started_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?)
        """,
        (
            scan_id,
            user_id,
            full_name,
            branch,
            lockfile_path,
            commit_sha,
            trigger,
            now_iso(),
        ),
    )

    return scan_id


def update_scan_commit(scan_id: str, commit_sha: str) -> None:
    _execute("UPDATE scans SET commit_sha = ? WHERE id = ?",
             (commit_sha, scan_id))


def finish_scan(
    scan_id: str,
    status: str,
    error: str | None,
    dependency_count: int,
    risk_summary: dict[str, int],
    contextual_summary: dict[str, int],
    result: dict[str, Any],
) -> None:
    blob = zlib.compress(json.dumps(result).encode("utf-8"), level=6)

    _execute(
        """
        UPDATE scans SET
            status = ?, error = ?, finished_at = ?, dependency_count = ?,
            summary_json = ?, contextual_json = ?, result_blob = ?
        WHERE id = ?
        """,
        (
            status,
            error,
            now_iso(),
            dependency_count,
            json.dumps(risk_summary),
            json.dumps(contextual_summary),
            blob,
            scan_id,
        ),
    )


def fail_scan(scan_id: str, error: str) -> None:
    _execute(
        "UPDATE scans SET status = 'failed', error = ?, finished_at = ? "
        "WHERE id = ?",
        (error, now_iso(), scan_id),
    )


def fail_interrupted_scans() -> int:
    """Called on startup: scans left 'running' by a restart can never finish."""

    cursor = _execute(
        "UPDATE scans SET status = 'failed', finished_at = ?, "
        "error = 'Scan was interrupted by a server restart.' "
        "WHERE status = 'running'",
        (now_iso(),),
    )
    return cursor.rowcount


def get_scan(user_id: int, scan_id: str) -> dict[str, Any] | None:
    rows = _query(
        "SELECT * FROM scans WHERE id = ? AND user_id = ?",
        (scan_id, user_id),
    )
    return _scan_dict(rows[0]) if rows else None


def get_scan_result(user_id: int, scan_id: str) -> dict[str, Any] | None:
    rows = _query(
        "SELECT result_blob FROM scans WHERE id = ? AND user_id = ?",
        (scan_id, user_id),
    )

    if not rows or rows[0]["result_blob"] is None:
        return None

    return json.loads(zlib.decompress(rows[0]["result_blob"]).decode("utf-8"))


def list_scans(
    user_id: int,
    full_name: str,
    limit: int = 50,
) -> list[dict[str, Any]]:
    rows = _query(
        """
        SELECT * FROM scans
        WHERE user_id = ? AND full_name = ?
        ORDER BY started_at DESC LIMIT ?
        """,
        (user_id, full_name, limit),
    )
    return [_scan_dict(row) for row in rows]


def has_active_or_done_scan_for_commit(
    user_id: int,
    full_name: str,
    lockfile_path: str,
    commit_sha: str,
) -> bool:
    rows = _query(
        """
        SELECT 1 FROM scans
        WHERE user_id = ? AND full_name = ? AND lockfile_path = ?
          AND commit_sha = ? AND status != 'failed'
        LIMIT 1
        """,
        (user_id, full_name, lockfile_path, commit_sha),
    )
    return bool(rows)


def has_running_scan(user_id: int, full_name: str) -> str | None:
    rows = _query(
        "SELECT id FROM scans WHERE user_id = ? AND full_name = ? "
        "AND status = 'running' LIMIT 1",
        (user_id, full_name),
    )
    return rows[0]["id"] if rows else None