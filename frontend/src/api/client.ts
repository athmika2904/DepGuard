import axios from "axios";
import type {
  GitHubRepoOption,
  GitHubStatus,
  RepoScan,
  ScanResult,
  ScanMode,
  TrackedRepository,
} from "../types";

const api = axios.create({
  baseURL: "/api",
  timeout: 120000
});

export async function uploadLockfile(file: File, project = "", remember = true): Promise<ScanResult> {
  const formData = new FormData();

  formData.append("lockfile", file);
  formData.append("project", project);
  formData.append("remember", String(remember));

  const response = await api.post<ScanResult>(
    "/scan",
    formData
  );

  return response.data;
}

// ---------------------------------------------------------------------------
// GitHub integration (Phase 2)
// Requests go through the Vite proxy, so the session cookie is same-origin.
// ---------------------------------------------------------------------------

export const GITHUB_LOGIN_URL = "/api/github/login";
let selectedConnection: string | null = null;
// Pin requests to this tab's selected identity, not a mutable browser cookie.
api.interceptors.request.use(config => {
  if (config.url?.startsWith("/github/") && selectedConnection) {
    config.headers.set("X-DepGuard-GitHub-Connection", selectedConnection);
  }
  return config;
});
export function githubLoginUrl(login: string): string {
  return GITHUB_LOGIN_URL + (login.trim() ? "?" + new URLSearchParams({login: login.trim()}) : "");
}
export async function switchGitHubConnection(connectionId: string): Promise<void> {
  await api.post("/github/connections/switch", {connection_id: connectionId});
}
export async function disconnectGitHubConnection(connectionId: string): Promise<void> {
  await api.post("/github/connections/disconnect", {connection_id: connectionId});
}

export async function getGitHubStatus(): Promise<GitHubStatus> {
  const response = await api.get<GitHubStatus>("/github/status");
  selectedConnection = response.data.active_connection_id;
  return response.data;
}

export async function disconnectGitHub(): Promise<void> {
  await api.post("/github/disconnect");
}

export async function listAccessibleRepos(): Promise<GitHubRepoOption[]> {
  const response = await api.get<GitHubRepoOption[]>("/github/repos");
  return response.data;
}

export async function listTrackedRepositories(): Promise<TrackedRepository[]> {
  const response = await api.get<TrackedRepository[]>("/github/repositories");
  return response.data;
}

export async function untrackRepository(fullName: string): Promise<void> {
  await api.delete(`/github/repositories/${fullName}`);
}

export async function scanRepository(
  fullName: string,
  branch?: string,
  lockfilePath?: string,
  mode: ScanMode = "custom"
): Promise<RepoScan> {
  const response = await api.post<RepoScan>("/github/scan", {
    full_name: fullName,
    branch: branch || null,
    lockfile_path: lockfilePath || null,
    mode,
  });
  return response.data;
}

export async function rescan(scanId: string): Promise<RepoScan> {
  const response = await api.post<RepoScan>(`/github/scans/${scanId}/rescan`);
  return response.data;
}

export async function listRepoScans(fullName: string): Promise<RepoScan[]> {
  const response = await api.get<RepoScan[]>("/github/scans", {
    params: { full_name: fullName },
  });
  return response.data;
}

export async function getRepoScanResult(scanId: string): Promise<ScanResult> {
  const response = await api.get<ScanResult>(`/github/scans/${scanId}/result`);
  return response.data;
}

export async function setAutoScan(
  fullName: string,
  enabled: boolean
): Promise<void> {
  await api.post("/github/autoscan", { full_name: fullName, enabled });
}

export function extractApiError(err: unknown, fallback: string): string {
  if (typeof err === "object" && err !== null && "response" in err) {
    const response = (err as {
      response?: { data?: { detail?: unknown } };
    }).response;

    const detail = response?.data?.detail;

    if (typeof detail === "string") return detail;
    return fallback;
  }

  return "Unable to connect to the backend. Make sure the API is running.";
}

export default api;


export async function discoverRepoLockfiles(fullName: string, branch: string): Promise<{commit_sha: string; lockfiles: {path: string; kind: "frontend" | "backend" | "other"}[]}> {
  const response = await api.get("/github/lockfiles", {params: {full_name: fullName, branch}});
  return response.data;
}



export async function openRepoScanResult(scanId: string): Promise<ScanResult> {
  const response = await api.post<ScanResult>(`/github/scans/${scanId}/open`);
  return response.data;
}


