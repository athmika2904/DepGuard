"""Thin async wrapper around the GitHub REST API and OAuth endpoints."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
from typing import Any
import logging
import httpx

from ..config import settings

API_URL = "https://api.github.com"
OAUTH_URL = "https://github.com"

MAX_LOCKFILE_BYTES = 5 * 1024 * 1024

FULL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class GitHubError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def validate_full_name(full_name: str) -> str:
    if not FULL_NAME_RE.match(full_name or ""):
        raise GitHubError(400, "Repository must look like 'owner/name'.")
    return full_name


def normalize_lockfile_path(path: str | None) -> str:
    cleaned = (path or "package-lock.json").strip().lstrip("/")

    if (
        not cleaned
        or ".." in cleaned.split("/")
        or not cleaned.lower().endswith(".json")
    ):
        raise GitHubError(
            400,
            "Lockfile path must be a relative .json path such as "
            "'package-lock.json' or 'apps/web/package-lock.json'.",
        )

    return cleaned


def _headers(
    token: str | None = None,
    accept: str = "application/vnd.github+json",
) -> dict[str, str]:
    headers = {
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "DepGuard",
    }

    if token:
        headers["Authorization"] = f"Bearer {token}"

    return headers


def _raise_for_status(response: httpx.Response, action: str) -> None:
    if response.status_code < 400:
        return

    try:
        message = response.json().get("message", "")
    except ValueError:
        message = ""

    logging.warning(
        "GitHub API error | action=%s | status=%s | "
        "remaining=%s | limit=%s | reset=%s | retry_after=%s",
        action,
        response.status_code,
        response.headers.get("x-ratelimit-remaining"),
        response.headers.get("x-ratelimit-limit"),
        response.headers.get("x-ratelimit-reset"),
        response.headers.get("retry-after"),
    )

    if response.status_code == 401:
        raise GitHubError(
            401,
            "GitHub rejected the access token. Disconnect and reconnect GitHub.",
        )

    if response.status_code == 403:
        remaining = response.headers.get("x-ratelimit-remaining")

        if remaining == "0":
            raise GitHubError(
                429,
                f"GitHub API rate limit reached while {action}. "
                "Try again after the rate limit resets."
            )

        raise GitHubError(
            403,
            f"GitHub denied access while {action}. {message}".strip(),
        )

    if response.status_code == 429:
        raise GitHubError(
            429,
            "GitHub API rate limit reached. Try again later."
        )

    if response.status_code == 404:
        raise GitHubError(
            404,
            f"Not found while {action}. Check the repository, branch and "
            "path, and that DepGuard has access to the repository.",
        )

    raise GitHubError(
        502,
        f"GitHub returned HTTP {response.status_code} while {action}. "
        f"{message}".strip(),
    )


class GitHubHTTPClient(httpx.AsyncClient):
    async def send(self, request, *args, **kwargs):
        try:
            return await super().send(request, *args, **kwargs)
        except httpx.TimeoutException as exc:
            raise GitHubError(504, "GitHub request timed out. Retry the request.") from exc
        except httpx.RequestError as exc:
            raise GitHubError(502, "Cannot reach GitHub. Check internet connectivity, proxy and TLS settings.") from exc


def _client() -> httpx.AsyncClient:
    return GitHubHTTPClient(timeout=30.0)


# ---------------------------------------------------------------------------
# OAuth
# ---------------------------------------------------------------------------

def build_authorize_url(state: str, login: str | None = None, challenge: str | None = None) -> str:
    query = urllib.parse.urlencode(
        {
            "client_id": settings.github_client_id,
            "redirect_uri": settings.github_redirect_uri,
            "scope": settings.github_oauth_scopes,
            "state": state,
            "allow_signup": "false",
            "prompt": "select_account",
            **({"login": login} if login else {}),
            **({"code_challenge": challenge, "code_challenge_method": "S256"} if challenge else {}),
        }
    )
    return f"{OAUTH_URL}/login/oauth/authorize?{query}"


async def exchange_code_for_token(code: str, verifier: str | None = None) -> str:
    async with _client() as client:
        response = await client.post(
            f"{OAUTH_URL}/login/oauth/access_token",
            headers={"Accept": "application/json", "User-Agent": "DepGuard"},
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": code,
                **({"code_verifier": verifier} if verifier else {}),
                "redirect_uri": settings.github_redirect_uri,
            },
        )

    if response.status_code != 200:
        raise GitHubError(502, "GitHub token exchange failed.")

    body = response.json()
    token = body.get("access_token")

    if not token:
        raise GitHubError(
            400,
            body.get("error_description")
            or "GitHub did not return an access token.",
        )

    return token


# ---------------------------------------------------------------------------
# REST calls
# ---------------------------------------------------------------------------

async def get_authenticated_user(token: str) -> dict[str, Any]:
    async with _client() as client:
        response = await client.get(
            f"{API_URL}/user", headers=_headers(token)
        )

    _raise_for_status(response, "reading your GitHub profile")
    return response.json()


async def get_repository(token: str, full_name: str) -> dict[str, Any]:
    async with _client() as client:
        response = await client.get(
            f"{API_URL}/repos/{full_name}", headers=_headers(token)
        )

    _raise_for_status(response, "reading the repository")
    return response.json()


async def list_accessible_repositories(
    token: str,
    max_pages: int = 5,
) -> list[dict[str, Any]]:
    repositories: list[dict[str, Any]] = []

    async with _client() as client:
        for page in range(1, max_pages + 1):
            response = await client.get(
                f"{API_URL}/user/repos",
                headers=_headers(token),
                params={
                    "per_page": 100,
                    "page": page,
                    "sort": "updated",
                    "affiliation": "owner,collaborator,organization_member",
                },
            )

            _raise_for_status(response, "listing repositories")

            batch = response.json()

            repositories.extend(
                {
                    "full_name": item["full_name"],
                    "private": item["private"],
                    "default_branch": item.get("default_branch") or "main",
                    "updated_at": item.get("pushed_at")
                    or item.get("updated_at"),
                    "language": item.get("language"),
                    "html_url": item["html_url"],
                    "archived": item.get("archived", False),
                }
                for item in batch
            )

            if len(batch) < 100:
                break

    return repositories


async def get_branch_head_sha(
    token: str,
    full_name: str,
    branch: str,
) -> str:
    async with _client() as client:
        response = await client.get(
            f"{API_URL}/repos/{full_name}/branches/"
            f"{urllib.parse.quote(branch, safe='')}",
            headers=_headers(token),
        )

    _raise_for_status(response, f"reading branch '{branch}'")
    return response.json()["commit"]["sha"]


async def fetch_lockfile(
    token: str,
    full_name: str,
    ref: str,
    path: str,
) -> dict[str, Any]:
    """Download and parse a lockfile at an exact commit (or branch)."""

    url = (
        f"{API_URL}/repos/{full_name}/contents/"
        f"{urllib.parse.quote(path, safe='/')}"
    )

    content = bytearray()

    async with _client() as client:
        async with client.stream(
            "GET",
            url,
            headers=_headers(token, accept="application/vnd.github.raw+json"),
            params={"ref": ref},
        ) as response:
            if response.status_code >= 400:
                await response.aread()

                if response.status_code == 404:
                    raise GitHubError(
                        404,
                        f"'{path}' was not found at commit {ref[:7]}. "
                        "DepGuard needs an npm package-lock.json "
                        "(lockfileVersion 2 or 3) committed to the repository.",
                    )

                _raise_for_status(response, f"downloading '{path}'")

            try:
                async for chunk in response.aiter_bytes():
                    content.extend(chunk)
                    if len(content) > MAX_LOCKFILE_BYTES:
                        raise GitHubError(413, "Lockfile exceeds the 5 MiB size limit.")
            except httpx.RequestError as exc:
                raise GitHubError(502, "GitHub lockfile download interrupted. Retry the scan.") from exc

    try:
        data = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise GitHubError(400, f"'{path}' is not valid JSON.")

    if not isinstance(data, dict):
        raise GitHubError(400, f"'{path}' must contain a JSON object.")

    return data


async def discover_lockfiles(token: str, full_name: str, sha: str) -> list[str]:
    async with _client() as client:
        response = await client.get(
            f"{API_URL}/repos/{full_name}/git/trees/{urllib.parse.quote(sha, safe='')}",
            headers=_headers(token), params={"recursive": "1"},
        )
    _raise_for_status(response, "discovering npm lockfiles")
    tree = response.json()
    paths = sorted({item["path"] for item in tree.get("tree", [])
                    if item.get("type") == "blob"
                    and item.get("path", "").split("/")[-1] == "package-lock.json"
                    and "node_modules" not in item["path"].split("/")})
    if tree.get("truncated"):
        raise GitHubError(409, "Repository tree is too large for reliable discovery. Enter the exact lockfile path.")
    return paths


async def resolve_lockfile_path(token: str, full_name: str, sha: str, path: str) -> str:
    """Prefer the requested path; discover a unique npm lockfile if root is missing."""
    try:
        await fetch_lockfile(token, full_name, sha, path)
        return path
    except GitHubError as exc:
        if exc.status_code != 404 or path != "package-lock.json":
            raise
    paths = await discover_lockfiles(token, full_name, sha)
    if len(paths) == 1:
        return paths[0]
    if paths:
        raise GitHubError(409, "Multiple npm lockfiles found. Enter one exact path: " + ", ".join(paths[:20]))
    raise GitHubError(404, f"No npm package-lock.json found in {full_name} at commit {sha[:7]}. Check the selected branch, committed files and GitHub access.")


# ---------------------------------------------------------------------------
# Webhooks
# ---------------------------------------------------------------------------

async def create_or_update_push_webhook(
    token: str,
    full_name: str,
    url: str,
    secret: str,
) -> int:
    config = {
        "url": url,
        "content_type": "json",
        "secret": secret,
        "insecure_ssl": "0",
    }

    async with _client() as client:
        response = await client.post(
            f"{API_URL}/repos/{full_name}/hooks",
            headers=_headers(token),
            json={"name": "web", "active": True, "events": ["push"],
                  "config": config},
        )

        if response.status_code == 422:
            # A hook with this URL probably exists already: reuse it.
            listing = await client.get(
                f"{API_URL}/repos/{full_name}/hooks",
                headers=_headers(token),
                params={"per_page": 100},
            )
            _raise_for_status(listing, "listing webhooks")

            for hook in listing.json():
                if hook.get("config", {}).get("url") == url:
                    updated = await client.patch(
                        f"{API_URL}/repos/{full_name}/hooks/{hook['id']}",
                        headers=_headers(token),
                        json={"active": True, "events": ["push"],
                              "config": config},
                    )
                    _raise_for_status(updated, "updating the webhook")
                    return int(hook["id"])

        if response.status_code in (403, 404):
            raise GitHubError(
                response.status_code,
                "Could not create the webhook. You need admin access to the "
                "repository and the 'write:repo_hook' OAuth scope "
                "(disconnect and reconnect GitHub if you connected earlier).",
            )

    _raise_for_status(response, "creating the webhook")
    return int(response.json()["id"])


async def delete_webhook(token: str, full_name: str, hook_id: int) -> None:
    async with _client() as client:
        response = await client.delete(
            f"{API_URL}/repos/{full_name}/hooks/{hook_id}",
            headers=_headers(token),
        )

    if response.status_code == 404:
        return  # already gone

    _raise_for_status(response, "deleting the webhook")


def verify_webhook_signature(
    secret: str,
    body: bytes,
    signature_header: str | None,
) -> bool:
    if not signature_header or not signature_header.startswith("sha256="):
        return False

    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"), body, hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(expected, signature_header)