"""Application settings.

The plain lockfile-upload scan does not need any of these values.
The GitHub integration (Phase 2) reads them from environment variables or
from a `.env` file in the project root (see `.env.example`).
"""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    # Reserved for later phases
    mongodb_uri: str | None = None
    mongodb_database: str = "depguard"
    # Server-side mail credentials. Never expose these to the frontend.
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None
    smtp_use_ssl: bool = False
    resend_api_key: str | None = None
    resend_from: str | None = None
    github_app_id: str | None = None
    github_private_key_path: str | None = None

    # ---- GitHub OAuth App (Phase 2) -------------------------------------
    # Fernet key, generated once and kept outside source control.
    github_token_encryption_key: str | None = None
    github_client_id: str | None = None
    github_client_secret: str | None = None

    # `repo` is needed to read private repositories' lockfiles.
    # Use "read:user public_repo write:repo_hook" for public repos only.
    github_oauth_scopes: str = "read:user repo write:repo_hook"

    # Must exactly match the callback URL registered in the GitHub OAuth App.
    # It points at the Vite dev server so the session cookie stays on the
    # same origin as the frontend (Vite proxies /api to the backend).
    github_redirect_uri: str = "http://localhost:5173/api/github/callback"

    # Where the browser is sent after the OAuth flow finishes.
    frontend_url: str = "http://localhost:5173"

    # ---- Automatic rescanning (webhooks) --------------------------------
    # Shared secret used to sign/verify GitHub webhook deliveries.
    github_webhook_secret: str | None = None

    # Publicly reachable base URL of this backend, e.g. an ngrok URL.
    # GitHub cannot call http://localhost, so webhooks need this.
    public_base_url: str | None = None

    # ---- Storage / sessions ---------------------------------------------
    session_ttl_days: int = 14
    session_cookie_secure: bool = False  # set True when served over HTTPS
    # Resend email API
        
    model_config = SettingsConfigDict(
        env_file=(PROJECT_ROOT / "backend" / ".env", PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()




