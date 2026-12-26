# DepGuard — Software Dependency Risk Analysis

DepGuard scans npm lockfiles (v2/v3), builds dependency graphs, queries OSV,
prioritizes findings with explainable risk factors and provides remediation
and research experiments. It supports multiple GitHub identities per verified
DepGuard account, repository-wide / frontend / backend / custom lockfile scans,
and optional webhook-triggered scans.

## Requirements
- Python 3.12 (recommended deployment runtime), Node.js 22 LTS, and npm.
- MongoDB Atlas (or a compatible MongoDB deployment).
- SMTP credentials for email verification and password reset.
- GitHub OAuth credentials for GitHub scanning; these are not required for manual
  scans, but the server always requires the stable token encryption key.

## Local setup (Windows PowerShell)
Extract this folder separately from your old copy. Keep your old .env file safe.
From the folder containing this README:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

Fill in .env. If you already have deployed or linked GitHub accounts, **reuse your
original GITHUB_TOKEN_ENCRYPTION_KEY**, MongoDB URI and database name.
Generate a key only for a new database:
```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```
Configure SMTP and GitHub OAuth. For local dev register callback
`http://localhost:5173/api/github/callback`. Start two terminals:
```powershell
# Terminal 1: project root, activated virtual environment
python -m uvicorn app.main:app --app-dir backend --reload --port 8000

# Terminal 2
cd frontend
npm ci
npm run dev
```
Open http://localhost:5173 (use localhost consistently, not alternating with
127.0.0.1). The Vite proxy forwards API calls to FastAPI.

## Production deployment (same-origin, recommended)
The supplied Dockerfile builds the frontend and serves its compiled assets from
FastAPI. Use a Docker-capable web service, not a static-only hosting service.
Set the build context to the project root. Configure all environment variables
in your hosting dashboard (do NOT commit .env).
Set:
- FRONTEND_URL=https://YOUR-DOMAIN
- GITHUB_REDIRECT_URI=https://YOUR-DOMAIN/api/github/callback (also update the OAuth app)
- PUBLIC_BASE_URL=https://YOUR-DOMAIN (if enabling automatic scans)
- SESSION_COOKIE_SECURE=true
- MONGODB_URI, MONGODB_DATABASE, GITHUB_TOKEN_ENCRYPTION_KEY
- SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM, SMTP_USE_SSL
- GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET and GITHUB_WEBHOOK_SECRET if using those features.
- PORT if the platform provides one; otherwise 8000.

Allow the deployment's outbound network access in MongoDB Atlas and use a
least-privilege database user. The host must permit outgoing HTTPS to GitHub,
OSV, EPSS and CISA KEV, and SMTP to your provider. Use HTTPS; do not expose
the development server. For health check use /health.

Without Docker:
```powershell
cd frontend
npm ci
npm run build
cd ..
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000
```
Set your production environment variables before starting. The frontend/dist
folder is required at runtime. Deploy the backend and compiled frontend together
so authentication cookies, relative /api requests, OAuth redirects and deep links
work on the same origin.

## Refresh and history
A successful manual scan (complete or partial) is saved server-side before its
response is returned. Opening a completed GitHub scan also saves an account-specific
active copy. The latest active result is compressed in MongoDB GridFS and restored
after refresh or a new login, including the dashboard, graph, vulnerabilities,
risk intelligence and remediation. The selected result belongs to the DepGuard
account, not to browser storage or another user. Existing history entries from
before this change contain summaries only; rerun the manual scan or open the
original GitHub scan once to seed the active result. Clearing history summaries
does not erase the active result or tracked repository results.
Research candidate validation scans intentionally do not replace the baseline.
Research Lab analysis, comparison and derived evidence drafts are kept in this
browser tab (subject to storage limits) and cleared on sign-out. Uploaded raw
files and ordinary page filters remain transient. Export research experiments
for permanent records; source files are still parsed locally.

## Tests
```powershell
$env:PYTHONPATH="$PWD\backend"
python -m pytest tests -v
node tests/test_phase4.cjs
cd frontend
npm run build
npm audit
```
Set MONGODB_TEST_URI to a **disposable** MongoDB server for live database integration
tests. They create and drop randomly named test databases. Never point them at
production credentials. The mock-based workspace tests do not require live MongoDB.

Before deployment, manually verify sign up with a real email, login, logout,
forgot password, two isolated accounts, GitHub OAuth / switching / disconnect,
complete repository scanning, refresh on every data page, and a real webhook
delivery if enabled. An unavailable external service can yield a partial scan
or unknown threat evidence. Ranking scores are experimental heuristics rather
than certified exploit probabilities. DepGuard does not apply upgrades or
guarantee runtime compatibility.

## Troubleshooting
- 401 on /api/auth/me while logged out is expected.
- No mail: verify SMTP credentials, provider port restrictions and spam folder.
- OAuth redirect failure: compare the callback URL and deployed domain exactly.
- If MongoDB startup fails: verify URI, database network access and credentials.
- Never rotate an existing encryption key without migrating stored GitHub tokens.
- Do not delete package-lock.json to fix installs; use npm ci.
