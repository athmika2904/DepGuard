import { snapshot } from "../api/history";
import React, {
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  ExternalLink,
  GitBranch,
  GitCommit,
  Github,
  History as HistoryIcon,
  Link2Off,
  Lock,
  LoaderCircle,
  RefreshCw,
  ScanSearch,
  Search,
  Trash2,
  XCircle,
  Zap,
} from "lucide-react";

import { ScanResultContext } from "../App";
import {
  githubLoginUrl,
  switchGitHubConnection,
  disconnectGitHubConnection,
  discoverRepoLockfiles,
  extractApiError,
  getGitHubStatus,
  getRepoScanResult,
  listAccessibleRepos,
  listRepoScans,
  listTrackedRepositories,
  rescan,
  scanRepository,
  setAutoScan,
  untrackRepository,
} from "../api/client";
import type {
  GitHubRepoOption,
  ScanMode,
  GitHubStatus,
  RepoScan,
  RepoScanStatus,
  TrackedRepository,
} from "../types";

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

type Notice = { kind: "error" | "success"; text: string } | null;

const scopeLabel = (path: string) => (({"@mode:all":"Complete repository", "@mode:frontend":"Frontend", "@mode:backend":"Backend"} as Record<string,string>)[path] ?? path);

const shortSha = (sha: string | null) => (sha ? sha.slice(0, 7) : "—");

const formatDate = (iso: string | null | undefined) =>
  iso ? new Date(iso).toLocaleString() : "—";

const triggerLabel: Record<RepoScan["trigger"], string> = {
  manual: "Manual scan",
  rescan: "Rescan",
  webhook: "Auto (push)",
};

const StatusPill: React.FC<{ status: RepoScanStatus }> = ({ status }) => {
  const styles: Record<RepoScanStatus, string> = {
    running: "bg-violet-400/10 text-violet-300",
    complete: "bg-emerald-400/10 text-emerald-300",
    partial: "bg-amber-400/10 text-amber-300",
    failed: "bg-rose-400/10 text-rose-300",
  };

  const icons: Record<RepoScanStatus, React.ReactNode> = {
    running: <LoaderCircle size={14} className="animate-spin" />,
    complete: <CheckCircle2 size={14} />,
    partial: <AlertTriangle size={14} />,
    failed: <XCircle size={14} />,
  };

  const labels: Record<RepoScanStatus, string> = {
    running: "Scanning",
    complete: "Complete",
    partial: "Partial",
    failed: "Failed",
  };

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 text-xs font-semibold ${styles[status]}`}
    >
      {icons[status]} {labels[status]}
    </span>
  );
};

const Stat: React.FC<{
  label: string;
  value: React.ReactNode;
  tone?: string;
}> = ({ label, value, tone = "text-white" }) => (
  <div>
    <p className="text-[10px] uppercase tracking-wider text-slate-500">
      {label}
    </p>
    <p className={`mt-1 text-xl font-bold ${tone}`}>{value}</p>
  </div>
);

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

const GitHubPage: React.FC = () => {
  const { setResult, addHistory } = useContext(ScanResultContext);
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [status, setStatus] = useState<GitHubStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [notice, setNotice] = useState<Notice>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [loginHint, setLoginHint] = useState("");
  const [accountAction, setAccountAction] = useState(false);


  const [repos, setRepos] = useState<TrackedRepository[]>([]);
  const [selectedRepo, setSelectedRepo] = useState<string | null>(null);
  const [scans, setScans] = useState<RepoScan[]>([]);

  // Repository picker
  const [options, setOptions] = useState<GitHubRepoOption[] | null>(null);
  const [optionsLoading, setOptionsLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<GitHubRepoOption | null>(null);
  const [branch, setBranch] = useState("");
  const [lockfilePath, setLockfilePath] = useState("package-lock.json");
  const [scanMode, setScanMode] = useState<ScanMode>("all");
  const [discovered, setDiscovered] = useState<{path: string; kind: "frontend" | "backend" | "other"}[]>([]);
  const [discoverySha, setDiscoverySha] = useState("");
  const [discovering, setDiscovering] = useState(false);
  const [discoveryError, setDiscoveryError] = useState("");
  useEffect(() => {
    let active = true;
    setDiscovered([]); setDiscoverySha(""); setDiscoveryError(""); setDiscovering(false);
    if (!picked || !branch.trim()) return;
    setDiscovering(true);
    const timer = window.setTimeout(() => {
      discoverRepoLockfiles(picked.full_name, branch.trim()).then(data => {
        if (!active) return;
        setDiscovered(data.lockfiles); setDiscoverySha(data.commit_sha);
      }).catch(err => { if (active) setDiscoveryError(extractApiError(err, "Discovery failed. Use a custom path.")); })
        .finally(() => { if (active) setDiscovering(false); });
    }, 300);
    return () => { active = false; window.clearTimeout(timer); };
  }, [picked, branch]);

  const selectedRepoRef = useRef<string | null>(null);
  selectedRepoRef.current = selectedRepo;

  const connected = status?.connected ?? false;

  // ---- Data loading -------------------------------------------------------

  const refreshRepos = useCallback(async () => {
    try {
      const data = await listTrackedRepositories();
      setRepos(data);
      setSelectedRepo((current) => current ?? data[0]?.full_name ?? null);
    } catch (err) {
      setNotice({
        kind: "error",
        text: extractApiError(err, "Could not load repositories."),
      });
    }
  }, []);

  const refreshScans = useCallback(async (fullName: string) => {
    try {
      setScans(await listRepoScans(fullName));
    } catch (err) {
      setNotice({kind: "error", text: extractApiError(err, "Could not load repository scan history.")});
    }
  }, []);

  const loadOptions = useCallback(async () => {
    setOptionsLoading(true);
    try {
      setOptions(await listAccessibleRepos());
    } catch (err) {
      setNotice({
        kind: "error",
        text: extractApiError(err, "Could not list your GitHub repositories."),
      });
    } finally {
      setOptionsLoading(false);
    }
  }, []);

  // Initial status + OAuth redirect feedback
  useEffect(() => {
    const oauthError = searchParams.get("github_error");

    if (oauthError) {
      setNotice({ kind: "error", text: oauthError });
    } else if (searchParams.get("connected")) {
      setNotice({ kind: "success", text: "GitHub connected successfully." });
    }

    if (oauthError || searchParams.get("connected")) {
      setSearchParams({}, { replace: true });
    }

    getGitHubStatus()
      .then(data => {
        const frontend = (data as GitHubStatus & {frontend_url?: string}).frontend_url;
        if (frontend && new URL(frontend).origin !== window.location.origin && ["localhost", "127.0.0.1"].includes(window.location.hostname) && ["localhost", "127.0.0.1"].includes(new URL(frontend).hostname)) {
          window.location.replace(new URL("/github" + window.location.search, frontend).href);
          return;
        }
        setStatus(data);
        if (searchParams.get("connected") && !data.connected) setNotice({kind:"error", text:"GitHub session cookie not received. Check that the frontend and callback use the same hostname and reconnect."});
      })
      .catch(() =>
        setNotice({
          kind: "error",
          text: "Unable to reach the backend. Make sure the API is running.",
        })
      )
      .finally(() => setStatusLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (connected) {
      refreshRepos();
      loadOptions();
    }
  }, [connected, refreshRepos, loadOptions]);

  useEffect(() => {
    if (selectedRepo) refreshScans(selectedRepo);
    else setScans([]);
  }, [selectedRepo, refreshScans]);

  // Poll while any scan is running (manual, rescan or webhook-triggered)
  const hasRunning = useMemo(
    () => repos.some((repo) => repo.latest_scan?.status === "running"),
    [repos]
  );

  useEffect(() => {
    if (!connected) return;

    const timer = window.setInterval(() => {
      refreshRepos();
      if (selectedRepoRef.current) refreshScans(selectedRepoRef.current);
    }, hasRunning ? 3000 : 12000);

    return () => window.clearInterval(timer);
  }, [connected, hasRunning, refreshRepos, refreshScans]);

  // ---- Actions ------------------------------------------------------------

  const run = async (key: string, action: () => Promise<void>) => {
    setBusy(key);
    setNotice(null);
    try {
      await action();
    } catch (err) {
      setNotice({
        kind: "error",
        text: extractApiError(err, "The request failed."),
      });
    } finally {
      setBusy(null);
    }
  };

  const handleScanPicked = () => {
    if (!picked) return;

    run("scan", async () => {
      await scanRepository(picked.full_name, branch.trim(), scanMode === "custom" ? lockfilePath.trim() : undefined, scanMode);
      setSelectedRepo(picked.full_name);
      setPicked(null);
      setQuery("");
      setNotice({
        kind: "success",
        text: `Scan started for ${picked.full_name}.`,
      });
      await refreshRepos();
      await refreshScans(picked.full_name);
      await loadOptions();
    });
  };

  const handleRescan = (repo: TrackedRepository) => {
    const scanId = repo.latest_scan?.id;
    if (!scanId) return;

    run(`rescan:${repo.full_name}`, async () => {
      await rescan(scanId);
      setSelectedRepo(repo.full_name);
      await refreshRepos();
      await refreshScans(repo.full_name);
    });
  };

  const handleViewResults = (scanId: string) =>
    run(`view:${scanId}`, async () => {
      const data = await getRepoScanResult(scanId);
      setResult(data);
      const scan = scans.find(item => item.id === scanId) ?? repos.map(repo => repo.last_completed_scan).find(item => item?.id === scanId);
      if (scan) addHistory(snapshot(data, scan.id, `${scan.full_name} · ${scopeLabel(scan.lockfile_path)}`, `github:${status?.active_connection_id}:${scan.full_name}:${scan.branch}:${scan.lockfile_path}`, scan.finished_at ?? scan.started_at));
      navigate("/dashboard");
    });

  const importTrends = () => run("import-trends", async () => {
    if (!selectedRepo) return;
    const records = (await listRepoScans(selectedRepo)).filter(s => s.status === "complete" || s.status === "partial").sort((a,b) => b.started_at.localeCompare(a.started_at)).slice(0,20);
    for (const scan of records) {
      const data = await getRepoScanResult(scan.id);
      addHistory(snapshot(data, scan.id, `${scan.full_name} · ${scopeLabel(scan.lockfile_path)}`, `github:${status?.active_connection_id}:${scan.full_name}:${scan.branch}:${scan.lockfile_path}`, scan.finished_at ?? scan.started_at));
    }
    navigate("/history");
  });

  const handleToggleAuto = (repo: TrackedRepository) =>
    run(`auto:${repo.full_name}`, async () => {
      await setAutoScan(repo.full_name, !repo.auto_scan);
      setNotice({
        kind: "success",
        text: repo.auto_scan
          ? `Automatic rescanning disabled for ${repo.full_name}.`
          : `Automatic rescanning enabled for ${repo.full_name}. New pushes that change lockfiles in ${scopeLabel(repo.lockfile_path)} will be scanned.`,
      });
      await refreshRepos();
    });

  const handleRemove = (repo: TrackedRepository) => {
    if (
      !window.confirm(
        `Stop tracking ${repo.full_name}? Its scan history will be deleted.`
      )
    )
      return;

    run(`remove:${repo.full_name}`, async () => {
      await untrackRepository(repo.full_name);
      if (selectedRepo === repo.full_name) setSelectedRepo(null);
      await refreshRepos();
      await loadOptions();
    });
  };

  // Reload after a connection change: discard stale repository selections,
  // in-flight UI responses and all account-specific page state.
  const changeConnection = async (id: string, disconnect = false) => {
    if (accountAction || busy) return;
    if (disconnect && !window.confirm("Disconnect this GitHub identity? Its saved scans are retained; automatic rescans for this connection are disabled.")) return;
    setAccountAction(true);
    try {
      if (disconnect) await disconnectGitHubConnection(id);
      else await switchGitHubConnection(id);
      window.location.assign("/github");
    } catch (err) {
      setNotice({kind: "error", text: extractApiError(err, "Could not change GitHub connection.")});
      setAccountAction(false);
    }
  };

  const accountPanel = (
    <section className="panel p-6 space-y-4">
      <div className="flex items-center gap-3">
        <Github size={24} className="text-violet-300" />
        <div><h2 className="font-bold text-white">GitHub accounts</h2>
        <p className="text-sm text-slate-400">Connect, switch or disconnect identities independently.</p></div>
      </div>
      {(status?.connections ?? []).map(connection => (
        <div key={connection.connection_id} className="flex flex-wrap items-center gap-3 rounded-xl border border-white/10 p-3">
          {connection.avatar_url && <img src={connection.avatar_url} alt="" className="h-10 w-10 rounded-full"/>}
          <div className="flex-1 min-w-0"><p className="font-semibold text-white">@{connection.login}</p><p className="text-xs text-slate-400">{connection.name ?? "GitHub account"}</p></div>
          {status?.active_connection_id === connection.connection_id ? <span className="text-emerald-300 text-sm">Active</span> :
            <button type="button" className="button-secondary" disabled={accountAction || !!busy} onClick={() => void changeConnection(connection.connection_id)}>Switch</button>}
          <button type="button" className="button-secondary" disabled={accountAction || !!busy} onClick={() => void changeConnection(connection.connection_id, true)}><Link2Off size={15}/> Disconnect</button>
        </div>
      ))}
      {status?.configured && <div className="flex flex-wrap items-center gap-3">
        <input className="input-dark flex-1 min-w-[220px]" value={loginHint} onChange={e => setLoginHint(e.target.value)} placeholder="GitHub username or email (optional)" maxLength={254} aria-label="Optional GitHub login hint" />
        <button type="button" className="button-primary" disabled={accountAction || !!busy} onClick={() => window.location.assign(githubLoginUrl(loginHint))}><Github size={17}/> Connect / reauthorize account</button>
      </div>}
      <p className="text-xs text-slate-500">GitHub verifies your identity on its own website. The selected login is only a hint; DepGuard never collects GitHub passwords or authentication codes.</p>
    </section>
  );

  // ---- Derived values -----------------------------------------------------

  const filteredOptions = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (options ?? [])
      .filter((option) => option.full_name.toLowerCase().includes(needle))
      .slice(0, 8);
  }, [options, query]);

  const totals = useMemo(() => {
    let vulnerabilities = 0;
    let critical = 0;
    let high = 0;

    for (const repo of repos) {
      const summary = repo.last_completed_scan?.risk_summary;
      vulnerabilities += summary?.total ?? 0;
      critical += summary?.critical ?? 0;
      high += summary?.high ?? 0;
    }

    return { vulnerabilities, critical, high };
  }, [repos]);

  // ---- Render: loading / setup / connect ----------------------------------

  if (statusLoading) {
    return (
      <div className="flex items-center gap-3 text-sm text-slate-400">
        <LoaderCircle className="animate-spin" size={18} /> Checking GitHub
        connection...
      </div>
    );
  }

  const noticeBox = notice && (
    <div
      className={`flex items-start gap-3 rounded-xl border p-4 text-sm ${
        notice.kind === "error"
          ? "border-rose-400/20 bg-rose-400/[0.06] text-rose-200"
          : "border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-200"
      }`}
    >
      {notice.kind === "error" ? (
        <AlertCircle size={18} className="shrink-0" />
      ) : (
        <CheckCircle2 size={18} className="shrink-0" />
      )}
      {notice.text}
    </div>
  );

  if (!status?.connected) {
    return (
      <div className="space-y-7">
        <div>
          <p className="eyebrow">GitHub integration</p>
          <h1 className="page-title mt-2">Connect GitHub</h1>
          <p className="page-subtitle">
            Scan the lockfile of any repository you can access, track it over
            time and rescan automatically when dependencies change.
          </p>
        </div>

        {noticeBox}
        {accountPanel}

        <section className="panel relative max-w-3xl overflow-hidden p-8">
          <div className="absolute -right-16 -top-16 h-56 w-56 rounded-full bg-violet-500/10 blur-3xl" />
          <div className="relative">
            <div className="mb-5 inline-flex rounded-xl border border-violet-400/20 bg-violet-400/10 p-3 text-violet-300">
              <Github size={27} />
            </div>

            {status && !status.configured ? (
              <>
                <h2 className="text-xl font-bold text-white">
                  GitHub OAuth is not configured yet
                </h2>
                <p className="mt-3 text-sm leading-6 text-slate-400">
                  Create a GitHub OAuth App, then add its credentials to a{" "}
                  <code className="rounded bg-white/10 px-1.5 py-0.5 text-xs">
                    .env
                  </code>{" "}
                  file in the project root and restart the backend:
                </p>
                <pre className="mt-4 overflow-x-auto rounded-xl bg-[#0b1323] p-4 text-xs leading-6 text-slate-300">
{`GITHUB_CLIENT_ID=your_client_id
GITHUB_CLIENT_SECRET=your_client_secret`}
                </pre>
              </>
            ) : (
              <>
                <h2 className="text-xl font-bold text-white">
                  Authorize DepGuard with GitHub
                </h2>
                <p className="mt-3 max-w-xl text-sm leading-6 text-slate-400">
                  DepGuard reads each selected repository's package-lock.json
                  and scans it with the existing scanner. Your files are
                  never modified.
                </p>
                <p className="mt-4 text-sm text-slate-400">Use the account manager above to connect or select a saved account.</p>
              </>
            )}
          </div>
        </section>
      </div>
    );
  }

  // ---- Render: connected --------------------------------------------------

  return (
    <div className="space-y-7">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <p className="eyebrow">GitHub integration</p>
          <h1 className="page-title mt-2">Repository security</h1>
          <p className="page-subtitle">
            Track repositories, review their latest scan and rescan on demand
            or automatically.
          </p>
        </div>

        <div className="flex items-center gap-3 rounded-2xl border border-white/10 bg-white/[0.03] p-3">
          {status.user?.avatar_url ? (
            <img
              src={status.user.avatar_url}
              alt=""
              className="h-9 w-9 rounded-full"
            />
          ) : (
            <Github size={22} className="text-slate-400" />
          )}
          <div className="text-sm">
            <p className="font-semibold text-white">{status.user?.login}</p>
            <p className="text-xs text-slate-500">Connected</p>
          </div>

        </div>
      </div>

      {noticeBox}
      {accountPanel}

      {/* Totals */}
      <section className="grid grid-cols-2 gap-4 xl:grid-cols-4">
        {[
          { label: "Tracked repositories", value: repos.length, tone: "text-white" },
          { label: "Open findings", value: totals.vulnerabilities, tone: "text-violet-300" },
          { label: "Critical", value: totals.critical, tone: "text-rose-300" },
          { label: "High", value: totals.high, tone: "text-orange-300" },
        ].map((item) => (
          <div key={item.label} className="panel p-5">
            <p className={`text-3xl font-bold ${item.tone}`}>{item.value}</p>
            <p className="mt-1 text-sm text-slate-400">{item.label}</p>
          </div>
        ))}
      </section>

      {/* Add a repository */}
      <section className="panel p-6">
        <div className="flex items-center gap-3">
          <div className="rounded-xl bg-violet-400/10 p-3 text-violet-300">
            <ScanSearch size={21} />
          </div>
          <div>
            <h2 className="font-bold text-white">Scan a repository</h2>
            <p className="mt-1 text-xs text-slate-500">
              Choose a repository you have access to. DepGuard fetches its
              lockfile at the branch's latest commit.
            </p>
          </div>
        </div>

        <div className="relative mt-5">
          <Search
            size={16}
            className="absolute left-4 top-1/2 -translate-y-1/2 text-slate-500"
          />
          <input
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={
              optionsLoading
                ? "Loading your repositories..."
                : "Search your repositories (owner/name)"
            }
            className="input-dark !pl-10"
          />
        </div>

        {(query.trim() || !picked) && (
          <div className="mt-3 divide-y divide-white/[0.06] overflow-hidden rounded-xl border border-white/[0.07]">
            {filteredOptions.length === 0 ? (
              <p className="p-4 text-sm text-slate-500">
                {optionsLoading
                  ? "Loading..."
                  : "No matching repositories."}
              </p>
            ) : (
              filteredOptions.map((option) => (
                <button
                  key={option.full_name}
                  type="button"
                  onClick={() => {
                    setPicked(option);
                    setBranch(option.default_branch);
                    setLockfilePath("package-lock.json");
                    setScanMode("all");
                    setQuery("");
                  }}
                  className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-white/[0.04]"
                >
                  <span className="flex min-w-0 items-center gap-2">
                    <span className="truncate text-sm font-medium text-white">
                      {option.full_name}
                    </span>
                    {option.private && (
                      <Lock size={13} className="shrink-0 text-slate-500" />
                    )}
                    {option.archived && (
                      <span className="rounded bg-white/10 px-1.5 py-0.5 text-[10px] text-slate-400">
                        archived
                      </span>
                    )}
                  </span>
                  <span className="flex shrink-0 items-center gap-3 text-xs text-slate-500">
                    {option.language}
                    {option.tracked && (
                      <span className="text-emerald-300">tracked</span>
                    )}
                  </span>
                </button>
              ))
            )}
          </div>
        )}

        {picked && (
          <div className="mt-4 space-y-4 rounded-xl border border-violet-400/20 bg-violet-400/[0.05] p-4">
            <p className="text-sm font-semibold text-white">
              {picked.full_name}
            </p>

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="text-xs text-slate-400">
                Branch
                <input
                  value={branch}
                  onChange={(event) => setBranch(event.target.value)}
                  className="input-dark mt-1.5"
                />
              </label>
              <label className="text-xs text-slate-400">Scan scope
                <select className="input-dark mt-1.5" value={scanMode} onChange={e => setScanMode(e.target.value as ScanMode)}>
                  <option value="all">Complete repository · all lockfiles</option>
                  <option value="frontend">Frontend projects</option>
                  <option value="backend">Backend projects</option>
                  <option value="custom">Custom lockfile</option>
                </select>
              </label>
            </div>
            {scanMode === "custom" && <label className="block text-xs text-slate-400">Exact lockfile path
              <input className="input-dark mt-1.5" value={lockfilePath} onChange={e => setLockfilePath(e.target.value)} list="repo-lockfiles" />
              <datalist id="repo-lockfiles">{discovered.map(p => <option key={p.path} value={p.path}/>)}</datalist>
            </label>}
            <div className="rounded-xl border border-cyan-400/15 bg-slate-950/60 p-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-cyan-300">Discovered lockfiles {discoverySha && `· ${shortSha(discoverySha)}`}</p>
              {discovering && <p className="mt-2 text-sm text-slate-400">Discovering repository projects…</p>}
              {discoveryError && <p className="mt-2 text-xs text-amber-300">{discoveryError}</p>}
              {!discovering && !discoveryError && discovered.length === 0 && <p className="mt-2 text-sm text-slate-400">No npm lockfiles detected.</p>}
              {discovered.map(p => { const included = scanMode === "all" || scanMode === p.kind || (scanMode === "custom" && lockfilePath === p.path); return <div key={p.path} className={`mt-2 flex items-center justify-between gap-3 rounded-lg border p-3 ${included ? "border-cyan-400/30 bg-cyan-400/10" : "border-white/5 opacity-50"}`}><span className="break-all text-xs text-slate-200">{p.path}</span><span className="shrink-0 text-xs uppercase text-slate-400">{p.kind} · {included ? "included" : "excluded"}</span></div>; })}
              <p className="mt-3 text-xs text-slate-500">Frontend/backend labels are folder-name heuristics. Root and unmatched projects are included in Complete repository mode. Scanning uses the current branch head.</p>
            </div>

            <div className="flex gap-3">
              <button
                onClick={handleScanPicked}
                disabled={busy === "scan" || !branch.trim() || (scanMode === "custom" && !lockfilePath.trim())}
                className="button-primary"
              >
                {busy === "scan" ? (
                  <LoaderCircle className="animate-spin" size={17} />
                ) : (
                  <ScanSearch size={17} />
                )}
                Scan repository
              </button>
              <button
                onClick={() => setPicked(null)}
                className="button-secondary"
              >
                Cancel
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Repository security dashboard */}
      <section className="space-y-4">
        <div>
          <p className="eyebrow">Repository security dashboard</p>
          <h2 className="mt-2 text-xl font-bold text-white">
            Tracked repositories
          </h2>
        </div>

        {repos.length === 0 ? (
          <div className="panel px-6 py-12 text-center text-sm text-slate-400">
            No repositories yet. Scan one above to start tracking it.
          </div>
        ) : (
          repos.map((repo) => {
            const latest = repo.latest_scan;
            const completed = repo.last_completed_scan;
            const summary = completed?.risk_summary;
            const context = completed?.contextual_summary;
            const isSelected = selectedRepo === repo.full_name;
            const scanning = latest?.status === "running";

            return (
              <article
                key={repo.full_name}
                className={`panel p-5 ${
                  isSelected ? "ring-1 ring-violet-400/40" : ""
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="truncate text-lg font-bold text-white">
                        {repo.full_name}
                      </h3>
                      {repo.private && (
                        <Lock size={14} className="text-slate-500" />
                      )}
                      {repo.html_url && (
                        <a
                          href={repo.html_url}
                          target="_blank"
                          rel="noreferrer"
                          className="text-slate-500 hover:text-white"
                          aria-label="Open on GitHub"
                        >
                          <ExternalLink size={14} />
                        </a>
                      )}
                    </div>

                    <p className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500">
                      <span className="flex items-center gap-1.5">
                        <GitBranch size={13} /> {repo.branch}
                      </span>
                      <span>{scopeLabel(repo.lockfile_path)}</span>
                      <span className="flex items-center gap-1.5">
                        <Clock3 size={13} />
                        Last scanned{" "}
                        {formatDate(completed?.finished_at ?? null)}
                      </span>
                      <span className="flex items-center gap-1.5 font-mono">
                        <GitCommit size={13} />
                        {shortSha(completed?.commit_sha ?? null)}
                      </span>
                    </p>
                  </div>

                  {latest && <StatusPill status={latest.status} />}
                </div>

                <div className="mt-5 grid grid-cols-2 gap-4 border-t border-white/[0.06] pt-4 sm:grid-cols-4">
                  <Stat
                    label="Dependencies"
                    value={completed?.dependency_count ?? "—"}
                  />
                  <Stat
                    label="Vulnerabilities"
                    value={summary?.total ?? "—"}
                    tone="text-violet-300"
                  />
                  <Stat
                    label="Critical"
                    value={summary?.critical ?? "—"}
                    tone="text-rose-300"
                  />
                  <Stat
                    label="High"
                    value={summary?.high ?? "—"}
                    tone="text-orange-300"
                  />
                </div>

                {context && (
                  <p className="mt-3 text-xs text-slate-500">
                    Context-aware priority: {context.critical} critical ·{" "}
                    {context.high} high · {context.medium} medium
                  </p>
                )}

                {latest?.error && (
                  <p
                    className={`mt-4 rounded-xl border p-3 text-xs leading-5 ${
                      latest.status === "failed"
                        ? "border-rose-400/20 bg-rose-400/[0.06] text-rose-200"
                        : "border-amber-400/15 bg-amber-400/[0.06] text-amber-200"
                    }`}
                  >
                    {latest.error}
                  </p>
                )}

                <div className="mt-5 flex flex-wrap items-center gap-2">
                  <button
                    onClick={() => handleRescan(repo)}
                    disabled={scanning || busy === `rescan:${repo.full_name}`}
                    className="button-primary !px-4 !py-2.5"
                  >
                    <RefreshCw
                      size={15}
                      className={scanning ? "animate-spin" : ""}
                    />
                    Rescan
                  </button>

                  {completed && (
                    <button
                      onClick={() => handleViewResults(completed.id)}
                      disabled={busy === `view:${completed.id}`}
                      className="button-secondary"
                    >
                      View results
                    </button>
                  )}

                  <button
                    onClick={() => setSelectedRepo(repo.full_name)}
                    className="button-secondary"
                  >
                    <HistoryIcon size={15} /> History
                  </button>

                  <button
                    onClick={() => handleToggleAuto(repo)}
                    disabled={busy === `auto:${repo.full_name}`}
                    className={`button-secondary ${
                      repo.auto_scan
                        ? "!border-emerald-400/30 !text-emerald-300"
                        : ""
                    }`}
                    title="Rescan automatically when the lockfile changes on push"
                  >
                    <Zap size={15} />
                    Auto-rescan {repo.auto_scan ? "on" : "off"}
                  </button>

                  <button
                    onClick={() => handleRemove(repo)}
                    className="button-secondary ml-auto border-rose-400/20 text-rose-300 hover:bg-rose-400/10"
                    aria-label={`Stop tracking ${repo.full_name}`}
                  >
                    <Trash2 size={15} />
                  </button>
                </div>
              </article>
            );
          })
        )}

        {!status.webhook_ready && repos.length > 0 && (
          <p className="text-xs leading-5 text-slate-600">
            Auto-rescan needs GITHUB_WEBHOOK_SECRET and PUBLIC_BASE_URL in the
            backend .env (GitHub cannot reach localhost, so use a tunnel such
            as ngrok during development).
          </p>
        )}
      </section>

      {/* Scan history for the selected repository */}
      {selectedRepo && (
        <section className="panel p-6">
          <p className="eyebrow">Repository scan history</p>
          <h2 className="mt-2 text-xl font-bold text-white">
            {selectedRepo}
          </h2>

          <button className="button-secondary mt-3" onClick={importTrends} disabled={busy !== null || !scans.some(s => s.status === "complete" || s.status === "partial")}>Import scan trends into local history</button>
          <p className="mt-2 text-xs text-slate-500">Stores up to 20 finding snapshots in this browser, including private repository package names and advisory IDs.</p>
          {scans.length === 0 ? (
            <p className="mt-5 text-sm text-slate-500">No scans yet.</p>
          ) : (
            <div className="mt-5 space-y-3">
              {scans.map((scan) => (
                <div
                  key={scan.id}
                  className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
                      <span>{formatDate(scan.started_at)}</span>
                      {scan.finished_at && <span className="text-cyan-300">{((new Date(scan.finished_at).getTime()-new Date(scan.started_at).getTime())/1000).toFixed(2)} s total job</span>}
                      <span className="flex items-center gap-1.5 font-mono">
                        <GitCommit size={13} /> {shortSha(scan.commit_sha)}
                      </span>
                      <span className="flex items-center gap-1.5">
                        <GitBranch size={13} /> {scan.branch}
                      </span>
                      <span>{triggerLabel[scan.trigger]}</span><span>{scopeLabel(scan.lockfile_path)}</span>
                    </div>
                    <StatusPill status={scan.status} />
                  </div>

                  {scan.risk_summary && (
                    <div className="mt-3 grid grid-cols-3 gap-3 sm:grid-cols-6">
                      <Stat label="Deps" value={scan.dependency_count ?? "—"} />
                      <Stat label="Findings" value={scan.risk_summary.total} />
                      <Stat
                        label="Critical"
                        value={scan.risk_summary.critical}
                        tone="text-rose-300"
                      />
                      <Stat
                        label="High"
                        value={scan.risk_summary.high}
                        tone="text-orange-300"
                      />
                      <Stat label="Medium" value={scan.risk_summary.medium} />
                      <Stat label="Low" value={scan.risk_summary.low} />
                    </div>
                  )}

                  {scan.error && (
                    <p className="mt-3 text-xs text-amber-200">{scan.error}</p>
                  )}

                  {(scan.status === "complete" ||
                    scan.status === "partial") && (
                    <button
                      onClick={() => handleViewResults(scan.id)}
                      disabled={busy === `view:${scan.id}`}
                      className="button-secondary mt-4 !px-3 !py-2 text-xs"
                    >
                      Load into dashboard
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
};

export default GitHubPage;