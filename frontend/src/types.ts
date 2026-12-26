export interface SeverityItem {
  type?: string;
  score?: string | number;
}

export type RiskLevel =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "unknown";

export type ScanMode = "custom" | "frontend" | "backend" | "all";
export interface RepositoryProject {
  path: string;
  kind: "frontend" | "backend" | "other";
  status: "complete" | "partial" | "failed";
  dependency_count?: number;
  risk_summary?: RiskSummary;
  contextual_summary?: RiskSummary;
  scan_duration_ms?: number | null;
  error?: string;
}

export interface Vulnerability {
  lockfile_path?: string;
  id: string;
  summary?: string | null;
  details?: string | null;
  aliases?: string[] | null;

  package_name: string;
  ecosystem: string;
  installed_version: string;

  affected_ranges?: unknown[] | null;
  fixed_versions?: string[] | null;
  recommended_fixed_versions?: string[] | null;

  remediation_status?:
    | "fix_available"
    | "no_fix_available"
    | "unknown"
    | null;

  references?: string[] | null;
  severity?: SeverityItem[] | null;

  published?: string | null;
  modified?: string | null;

  dependency_paths?: string[][] | null;
  direct?: boolean | null;
  dependency_depth?: number | null;

  cvss_score?: number | null;
  cvss_severity?: string | null;

  risk_score?: number | null;
  risk_level?: RiskLevel | null;
  risk_factors?: Record<string, number>;
  risk_reasons?: string[];

  score_confidence?:
    | "high"
    | "medium"
    | "low"
    | null;

  dependency_scopes?: string[];
  dependency_path_count?: number | null;
  dependency_paths_truncated?: boolean;

  context_score?: number | null;
  context_factors?: Record<string, number>;
  context_reasons?: string[];

  contextual_risk_score?: number | null;
  contextual_risk_level?: RiskLevel | null;
  contextual_risk_factors?: Record<string, number>;
  contextual_risk_reasons?: string[];

  contextual_score_confidence?:
    | "high"
    | "medium"
    | "low"
    | null;
}

export interface GraphNode {
  lockfile_path?: string;
  id: string;
  name?: string;
  version?: string;
  path?: string;
  direct?: boolean;
  scope?: string[];
  parents?: string[];
  depth?: number;
}

export interface GraphEdge {
  source: string;
  target: string;
  dep_type?: string[] | string;
}

export interface DependencyGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface RiskSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
  total: number;
}

export interface RemediationLeverageCandidate {
  lockfile_path?: string;
  node_id: string;

  package_name: string;
  installed_version: string;

  scopes: string[];

  affected_vulnerable_installations: number;
  affected_advisories: number;
  affected_dependency_paths: number;

  coverage_percent: number;

  vulnerable_packages: string[];

  path_count_truncated: boolean;

  interpretation: string;
}

export interface RemediationLeverage {
  total_vulnerable_installations: number;

  total_advisories: number;

  total_observed_vulnerable_paths: number;

  path_counts_are_lower_bounds: boolean;

  candidates: RemediationLeverageCandidate[];

  method: string;
}

export interface ScanResult {
  workspace_entry?: ScanHistoryEntry;
  workspace_id?: string;
  scan_mode?: ScanMode;
  repository_duration_ms?: number;
  lockfile_paths?: string[];
  projects?: RepositoryProject[];
  unique_findings?: number;
  scan_duration_ms?: number | null;
  client_duration_ms?: number;
  status: "complete" | "partial";

  vulnerabilities: Record<
    string,
    Vulnerability[]
  >;

  errors: Record<string, string>;

  graph: DependencyGraph | null;

  risk_summary: RiskSummary;

  remediation_leverage?: RemediationLeverage;
}

export interface ScanHistoryEntry {
  project?: string;
  findings?: string[];
  average_risk?: number | null;
  scan_duration_ms?: number | null;
  id: string;
  file_name: string;
  scanned_at: string;
  status: "complete" | "partial";
  risk_summary: RiskSummary;
}

// ---------------------------------------------------------------------------
// Phase 2 - GitHub integration
// ---------------------------------------------------------------------------

export interface GitHubUser {
  login: string;
  name?: string | null;
  avatar_url?: string | null;
}

export interface GitHubConnection extends GitHubUser {
  connection_id: string;
}

export interface GitHubStatus {
  configured: boolean;
  connected: boolean;
  user: GitHubConnection | null;
  connections: GitHubConnection[];
  active_connection_id: string | null;
  webhook_ready: boolean;
}

export interface GitHubRepoOption {
  full_name: string;
  private: boolean;
  default_branch: string;
  updated_at: string | null;
  language: string | null;
  html_url: string;
  archived: boolean;
  tracked: boolean;
}

export type RepoScanStatus = "running" | "complete" | "partial" | "failed";

export interface RepoScan {
  id: string;
  full_name: string;
  branch: string;
  lockfile_path: string;
  commit_sha: string | null;
  trigger: "manual" | "rescan" | "webhook";
  status: RepoScanStatus;
  error: string | null;
  started_at: string;
  finished_at: string | null;
  dependency_count: number | null;
  risk_summary: RiskSummary | null;
  contextual_summary: RiskSummary | null;
}

export interface TrackedRepository {
  full_name: string;
  branch: string;
  lockfile_path: string;
  private: boolean;
  html_url: string | null;
  auto_scan: boolean;
  latest_scan: RepoScan | null;
  last_completed_scan: RepoScan | null;
}