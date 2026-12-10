"""GitHub integration endpoints (Phase 2).

OAuth login, repository listing, repository scans, scan history, rescans
and push-webhook based automatic rescanning.
"""

from __future__ import annotations

import json
import logging
import secrets
import urllib.parse
from typing import Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from ..config import settings
from ..services import github_client as gh
from ..services import storage, account_service as accounts
from ..services.repository_scan import PREFIX, classify, policy_mode, select_paths, scan_projects
from ..services.phase3 import run_scan
from ..services.scan_service import (
    ScanServiceError,
    count_dependencies,
    scan_lockfile_data,
    summarize_contextual_levels,
)

router = APIRouter(prefix="/api/github", tags=["github"])

SESSION_COOKIE = "depguard_session"
STATE_COOKIE = "depguard_oauth_state"

# GitHub lists at most 20 commits per push event.
WEBHOOK_COMMIT_LIST_LIMIT = 20


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_configured() -> bool:
    return bool(settings.github_client_id and settings.github_client_secret)


def _webhook_ready() -> bool:
    return bool(settings.github_webhook_secret and settings.public_base_url)


def _require_configured() -> None:
    if not _is_configured():
        raise HTTPException(
            status_code=503,
            detail=(
                "GitHub integration is not configured. Set GITHUB_CLIENT_ID "
                "and GITHUB_CLIENT_SECRET in the .env file and restart the "
                "backend."
            ),
        )


def _optional_user(request: Request) -> dict[str, Any] | None:
    session_id = request.cookies.get(SESSION_COOKIE)
    user = storage.get_session_user(session_id) if session_id else None
    account = getattr(request.state, "account", None)
    return user if user and account and accounts.owns_github(account["id"], user["id"]) else None


def current_user(request: Request) -> dict[str, Any]:
    user = _optional_user(request)

    if user is None:
        raise HTTPException(status_code=401, detail="Not connected to GitHub")

    return user


def _github_http_error(exc: gh.GitHubError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.message)


def _frontend_redirect(**params: str) -> RedirectResponse:
    query = urllib.parse.urlencode(params)
    return RedirectResponse(
        f"{settings.frontend_url.rstrip('/')}/github?{query}"
    )


# ---------------------------------------------------------------------------
# Background scan job
# ---------------------------------------------------------------------------

async def _run_repository_scan(
    scan_id: str,
    token: str,
    full_name: str,
    branch: str,
    lockfile_path: str,
    commit_sha: str | None,
) -> None:
    """Fetch the lockfile at an exact commit, scan it and store the result."""

    try:
        sha = commit_sha or await gh.get_branch_head_sha(
            token, full_name, branch
        )
        storage.update_scan_commit(scan_id, sha)

        mode = policy_mode(lockfile_path)
        if mode:
            payload = await scan_projects(token, full_name, sha, mode, run_scan)
        else:
            data = await gh.fetch_lockfile(token, full_name, sha, lockfile_path)
            payload = await scan_lockfile_data(data, scanner=run_scan)

        lookup_errors = len(payload.get("errors") or {})

        storage.finish_scan(
            scan_id=scan_id,
            status=payload["status"],
            error=(
                f"{lookup_errors} package lookup(s) failed; findings may be "
                "incomplete."
                if lookup_errors
                else None
            ),
            dependency_count=count_dependencies(payload),
            risk_summary=payload["risk_summary"],
            contextual_summary=summarize_contextual_levels(payload),
            result=payload,
        )

    except gh.GitHubError as exc:
        storage.fail_scan(scan_id, exc.message)

    except ScanServiceError as exc:
        storage.fail_scan(scan_id, exc.detail)

    except Exception:
        logging.exception("Repository scan %s failed", scan_id)
        storage.fail_scan(scan_id, "Internal scan error")


def _start_scan(
    background_tasks: BackgroundTasks,
    user: dict[str, Any],
    full_name: str,
    branch: str,
    lockfile_path: str,
    trigger: str,
    commit_sha: str | None = None,
) -> dict[str, Any]:
    scan_id = storage.create_scan(
        user_id=user["id"],
        full_name=full_name,
        branch=branch,
        lockfile_path=lockfile_path,
        trigger=trigger,
        commit_sha=commit_sha,
    )

    background_tasks.add_task(
        _run_repository_scan,
        scan_id,
        user["access_token"],
        full_name,
        branch,
        lockfile_path,
        commit_sha,
    )

    scan = storage.get_scan(user["id"], scan_id)
    assert scan is not None
    return scan


# ---------------------------------------------------------------------------
# Connection / OAuth
# ---------------------------------------------------------------------------

@router.get("/status")
async def github_status(request: Request):
    user = _optional_user(request)

    return {
        "configured": _is_configured(),
        "connected": user is not None,
        "user": (
            {
                "login": user["login"],
                "name": user["name"],
                "avatar_url": user["avatar_url"],
            }
            if user
            else None
        ),
        "webhook_ready": _webhook_ready(),
        "frontend_url": settings.frontend_url,
    }


@router.get("/login")
async def github_login(request: Request):
    _require_configured()

    state = secrets.token_urlsafe(24)

    response = RedirectResponse(gh.build_authorize_url(state))
    response.set_cookie(
        STATE_COOKIE,
        state + "." + accounts.digest(request.cookies[accounts.COOKIE]),
        max_age=600,
        httponly=True,
        samesite="lax",
        secure=settings.session_cookie_secure,
    )
    return response


@router.get("/callback")
async def github_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    _require_configured()

    if error:
        return _frontend_redirect(github_error=f"GitHub denied access: {error}")

    expected_state = request.cookies.get(STATE_COOKIE)

    if (
        not code
        or not state
        or not expected_state
        or not secrets.compare_digest(state + "." + accounts.digest(request.cookies[accounts.COOKIE]), expected_state)
    ):
        return _frontend_redirect(
            github_error="Invalid OAuth state. Please try connecting again."
        )

    try:
        token = await gh.exchange_code_for_token(code)
        profile = await gh.get_authenticated_user(token)

    except gh.GitHubError as exc:
        return _frontend_redirect(github_error=exc.message)

    account = request.state.account
    if not accounts.link_github(account["id"], profile["id"]):
        return _frontend_redirect(github_error="This GitHub identity is linked to another DepGuard account, or this account already has a different GitHub identity.")

    storage.upsert_user(
        user_id=profile["id"],
        login=profile["login"],
        name=profile.get("name"),
        avatar_url=profile.get("avatar_url"),
        access_token=token,
    )

    session_id = storage.create_session(
        profile["id"], settings.session_ttl_days
    )

    response = _frontend_redirect(connected="1")
    response.delete_cookie(STATE_COOKIE)
    response.set_cookie(
        SESSION_COOKIE,
        session_id,
        max_age=settings.session_ttl_days * 24 * 3600,
        httponly=True,
        samesite="lax",
        secure=settings.session_cookie_secure,
    )
    return response


@router.post("/disconnect")
async def github_disconnect(
    request: Request,
    user: dict = Depends(current_user),
):
    """Remove webhooks (best effort), forget the token and end the session."""

    for repo in storage.list_repositories(user["id"]):
        if repo["auto_scan"] and repo["webhook_id"]:
            try:
                await gh.delete_webhook(
                    user["access_token"], repo["full_name"], repo["webhook_id"]
                )
            except gh.GitHubError:
                logging.warning(
                    "Could not delete webhook for %s", repo["full_name"]
                )

    storage.disconnect_user(user["id"])

    response = JSONResponse({"disconnected": True})
    response.delete_cookie(SESSION_COOKIE)
    return response


# ---------------------------------------------------------------------------
# Repositories
# ---------------------------------------------------------------------------

@router.get("/repos")
async def list_repos(user: dict = Depends(current_user)):
    """Repositories the connected account can access."""

    try:
        repositories = await gh.list_accessible_repositories(
            user["access_token"]
        )
    except gh.GitHubError as exc:
        raise _github_http_error(exc)

    tracked = {
        repo["full_name"] for repo in storage.list_repositories(user["id"])
    }

    return [
        {**repo, "tracked": repo["full_name"] in tracked}
        for repo in repositories
    ]


@router.get("/repositories")
async def list_tracked_repositories(user: dict = Depends(current_user)):
    """Repository security dashboard data: tracked repos + latest scans."""

    repositories = storage.list_repositories(user["id"])

    for repo in repositories:
        repo.pop("user_id", None)
        repo.pop("webhook_id", None)

    return repositories


@router.delete("/repositories/{owner}/{name}")
async def untrack_repository(
    owner: str,
    name: str,
    user: dict = Depends(current_user),
):
    full_name = gh.validate_full_name(f"{owner}/{name}")
    repo = storage.get_repository(user["id"], full_name)

    if repo is None:
        raise HTTPException(status_code=404, detail="Repository not tracked")

    if repo["auto_scan"] and repo["webhook_id"]:
        try:
            await gh.delete_webhook(
                user["access_token"], full_name, repo["webhook_id"]
            )
        except gh.GitHubError:
            logging.warning("Could not delete webhook for %s", full_name)

    storage.delete_repository(user["id"], full_name)
    return {"removed": full_name}


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------

@router.get("/lockfiles")
async def list_lockfiles(full_name: str, branch: str, user: dict = Depends(current_user)):
    try:
        full_name = gh.validate_full_name(full_name)
        sha = await gh.get_branch_head_sha(user["access_token"], full_name, branch)
        paths = await gh.discover_lockfiles(user["access_token"], full_name, sha)
        return {"commit_sha": sha, "lockfiles": [{"path": p, "kind": classify(p)} for p in paths]}
    except gh.GitHubError as exc:
        raise _github_http_error(exc)


class ScanRequest(BaseModel):
    full_name: str
    branch: str | None = Field(default=None, max_length=255)
    lockfile_path: str | None = Field(default=None, max_length=1024)
    mode: Literal["custom", "frontend", "backend", "all"] = "custom"


@router.post("/scan")
async def scan_repository(
    body: ScanRequest,
    background_tasks: BackgroundTasks,
    user: dict = Depends(current_user),
):
    try:
        full_name = gh.validate_full_name(body.full_name)
        lockfile_path = gh.normalize_lockfile_path(body.lockfile_path)
        repo_info = await gh.get_repository(user["access_token"], full_name)

    except gh.GitHubError as exc:
        raise _github_http_error(exc)

    running = storage.has_running_scan(user["id"], full_name)

    if running:
        scan = storage.get_scan(user["id"], running)
        raise HTTPException(status_code=409, detail="A scan is already running for this repository. Wait for it to finish.")

    branch = (body.branch or repo_info.get("default_branch") or "main").strip()

    try:
        sha = await gh.get_branch_head_sha(user["access_token"], full_name, branch)
        if body.mode == "custom":
            lockfile_path = await gh.resolve_lockfile_path(user["access_token"], full_name, sha, lockfile_path)
        else:
            lockfile_path = PREFIX + body.mode
    except gh.GitHubError as exc:
        raise _github_http_error(exc)

    storage.upsert_repository(
        user_id=user["id"],
        full_name=full_name,
        branch=branch,
        lockfile_path=lockfile_path,
        private=bool(repo_info.get("private")),
        html_url=repo_info.get("html_url"),
    )

    scan = _start_scan(
        background_tasks, user, full_name, branch, lockfile_path, "manual", commit_sha=sha
    )
    return JSONResponse(scan, status_code=202)


@router.post("/scans/{scan_id}/rescan")
async def rescan(
    scan_id: str,
    background_tasks: BackgroundTasks,
    user: dict = Depends(current_user),
):
    """Scan the latest commit of the same branch/lockfile as a past scan."""

    previous = storage.get_scan(user["id"], scan_id)

    if previous is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    running = storage.has_running_scan(user["id"], previous["full_name"])

    if running:
        return JSONResponse(
            storage.get_scan(user["id"], running), status_code=202
        )

    scan = _start_scan(
        background_tasks,
        user,
        previous["full_name"],
        previous["branch"],
        previous["lockfile_path"],
        "rescan",
    )
    return JSONResponse(scan, status_code=202)


@router.get("/scans")
async def scan_history(
    full_name: str,
    limit: int = 50,
    user: dict = Depends(current_user),
):
    gh.validate_full_name(full_name)
    return storage.list_scans(user["id"], full_name, max(1, min(limit, 200)))


@router.get("/scans/{scan_id}")
async def scan_detail(scan_id: str, user: dict = Depends(current_user)):
    scan = storage.get_scan(user["id"], scan_id)

    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    return scan


@router.get("/scans/{scan_id}/result")
async def scan_result(scan_id: str, user: dict = Depends(current_user)):
    """The full scan result, in the same shape as POST /api/scan."""

    result = storage.get_scan_result(user["id"], scan_id)

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="No stored result for this scan (it may have failed).",
        )

    return JSONResponse(result)


# ---------------------------------------------------------------------------
# Automatic rescanning (webhooks)
# ---------------------------------------------------------------------------

class AutoScanRequest(BaseModel):
    full_name: str
    enabled: bool


@router.post("/autoscan")
async def toggle_autoscan(
    body: AutoScanRequest,
    user: dict = Depends(current_user),
):
    full_name = gh.validate_full_name(body.full_name)
    repo = storage.get_repository(user["id"], full_name)

    if repo is None:
        raise HTTPException(
            status_code=404, detail="Scan the repository once before enabling "
                                    "automatic rescans."
        )

    try:
        if body.enabled:
            if not _webhook_ready():
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "Automatic rescanning needs GITHUB_WEBHOOK_SECRET and "
                        "PUBLIC_BASE_URL in .env. GitHub cannot reach "
                        "localhost, so use a tunnel such as ngrok for "
                        "development."
                    ),
                )

            hook_url = (
                settings.public_base_url.rstrip("/") + "/api/github/webhook"
            )

            hook_id = await gh.create_or_update_push_webhook(
                user["access_token"],
                full_name,
                hook_url,
                settings.github_webhook_secret,
            )

            storage.set_auto_scan(user["id"], full_name, True, hook_id)

        else:
            if repo["webhook_id"]:
                await gh.delete_webhook(
                    user["access_token"], full_name, repo["webhook_id"]
                )

            storage.set_auto_scan(user["id"], full_name, False, None)

    except gh.GitHubError as exc:
        raise _github_http_error(exc)

    return {"full_name": full_name, "auto_scan": body.enabled}


@router.post("/webhook")
async def github_webhook(request: Request, background_tasks: BackgroundTasks):
    """Receives signed GitHub push events and rescans changed lockfiles."""

    secret = settings.github_webhook_secret

    if not secret:
        raise HTTPException(status_code=503, detail="Webhook not configured")

    body = await request.body()

    if not gh.verify_webhook_signature(
        secret, body, request.headers.get("X-Hub-Signature-256")
    ):
        raise HTTPException(status_code=401, detail="Invalid signature")

    event = request.headers.get("X-GitHub-Event", "")

    if event == "ping":
        return {"msg": "pong"}

    if event != "push":
        return {"ignored": f"event '{event}'"}

    try:
        payload = json.loads(body)
        full_name = payload["repository"]["full_name"]
        ref = payload["ref"]
        after = payload["after"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status_code=400, detail="Malformed push payload")

    if payload.get("deleted"):
        return {"ignored": "branch deleted"}

    commits = payload.get("commits") or []
    started = 0

    for repo in storage.find_auto_scan_repositories(full_name):

        if ref != f"refs/heads/{repo['branch']}":
            continue

        lockfile_path = repo["lockfile_path"]

        # Only rescan when the lockfile changed. If GitHub truncated the
        # commit list we cannot tell, so scan anyway.
        truncated = len(commits) >= WEBHOOK_COMMIT_LIST_LIMIT or not commits

        mode = policy_mode(lockfile_path)
        changed = {path for commit in commits for key in ("added", "modified", "removed") for path in (commit.get(key) or [])}
        touched = any(
            path.split("/")[-1] == "package-lock.json" and "node_modules" not in path.split("/")
            and (mode == "all" or classify(path) == mode)
            for path in changed
        ) if mode else lockfile_path in changed

        if not truncated and not touched:
            continue

        if storage.has_active_or_done_scan_for_commit(
            repo["user_id"], full_name, lockfile_path, after
        ):
            continue

        user = {"id": repo["user_id"], "access_token": repo["access_token"]}

        _start_scan(
            background_tasks,
            user,
            full_name,
            repo["branch"],
            lockfile_path,
            "webhook",
            commit_sha=after,
        )
        started += 1

    return {"scans_started": started}