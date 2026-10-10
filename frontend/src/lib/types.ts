// Types mirroring the CommitShield API (backend/app/schemas.py, engine.py).

export type Role = "admin" | "maintainer" | "reviewer" | "developer";
export type Outcome = "PASS" | "WARN" | "BLOCK";
export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown";
export type Tool = "semgrep" | "gitleaks" | "osv-scanner";
export type ScannerState = "ok" | "failed" | "missing" | "invalid";
export type Effect = "BLOCK" | "WARN" | "PASS" | "INFO";

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface User {
  id: number;
  github_user_id: number;
  name: string;
  role: Role;
  created_at: string;
}

export interface Repository {
  id: number;
  github_repo_id: number;
  full_name: string;
  default_branch: string;
  has_ci_token: boolean;
  app_installed: boolean;
  retention_days: number | null;
  latest_scan_id: number | null;
  latest_outcome: Outcome | null;
  latest_risk_score: number | null;
  latest_scan_at: string | null;
}

export interface Scan {
  id: number;
  repository_id: number;
  commit_sha: string;
  scan_type: "pull_request" | "push" | "manual";
  branch: string;
  base_branch: string | null;
  pr_number: number | null;
  status: string;
  started_at: string;
  completed_at: string | null;
  outcome: Outcome | null;
  risk_score: number | null;
}

export interface RecentScan extends Scan {
  repository: string;
}

export interface ScannerStatus {
  tool: string;
  status: ScannerState;
  version?: string | null;
  exit_code?: number | null;
  detail?: string | null;
}

export interface Reason {
  rule: string;
  effect: Effect;
  finding_ids: number[];
  explanation: string;
}

export interface Decision {
  scan_id: number;
  repository: string;
  commit_sha: string;
  policy_name: string;
  policy_version: number;
  policy_hash: string;
  decision: Outcome;
  decisive_rule: string | null;
  decision_reasons: Reason[];
  counts_by_severity: Record<Severity, number>;
  risk_score: number;
  scanner_statuses: ScannerStatus[];
  evaluated_at: string;
}

export interface ScanDetail extends Scan {
  repository: string;
  tool_versions: Record<string, { version: string; image?: string }>;
  finding_count: number;
  decision: Decision | null;
}

/** GET /api/scans/{id}/raw-output: what each scanner printed (secret-looking values masked). */
export interface RawScannerOutput {
  tool: string;
  status: ScannerState;
  exit_code: number | null;
  stdout: string | null;
  stderr: string | null;
}

export interface Finding {
  id: number;
  scan_id: number;
  fingerprint: string;
  source_tool: Tool;
  rule_id: string;
  severity: Severity;
  original_severity: string | null;
  confidence: string | null;
  file_path: string | null;
  line_start: number | null;
  ecosystem: string | null;
  package: string | null;
  package_version: string | null;
  advisory_id: string | null;
  fixed_version: string | null;
  message_redacted: string;
  status: "open" | "excepted" | "fixed";
}

export type ExceptionState = "pending" | "awaiting_second_approval" | "active" | "expired" | "rejected" | "revoked";

export interface PolicyException {
  id: number;
  fingerprint: string;
  repository_id: number;
  summary: string;
  reason: string;
  severity: string;
  status: "pending" | "approved" | "rejected" | "revoked";
  state: ExceptionState;
  active: boolean;
  required_approvals: number;
  approvals: number;
  requested_by: number;
  requested_by_name: string;
  approved_by: number | null;
  approved_by_name: string | null;
  second_approver_id: number | null;
  second_approver_name: string | null;
  expires_at: string;
  created_at: string;
  decided_at: string | null;
}

export interface FindingDetail extends Finding {
  remediation: string | null;
  reference_url: string | null;
  snippet: { start: number; lines: string[] } | null;
  source_ids: string[];
  first_seen: string;
  last_seen: string;
  repository_id: number;
  repository: string;
  commit_sha: string;
  exception: PolicyException | null;
}

export interface Totals {
  repositories: number;
  scans: number;
  scans_30d: number;
  blocked_prs: number;
  open_criticals: number;
  open_findings: number;
  pass_rate_30d: number;
}

export interface DashboardSummary {
  totals: Totals;
  recent_scans: RecentScan[];
  severity_trend: { date: string; counts: Record<Severity, number> }[];
  outcomes_30d: Record<Outcome, number>;
  outcome_ratio_30d: Record<Outcome, number>;
  top_risky_repos: { repository_id: number; full_name: string; scan_id: number; outcome: Outcome; risk_score: number }[];
}

export type ActionEffect = "BLOCK" | "WARN" | "PASS";
export type Actions = Record<string, { protected: ActionEffect; other: ActionEffect }>;

export interface PolicyOut {
  repository_id: number;
  version: number;
  is_default: boolean;
  policy_hash: string;
  policy: { name: string; description: string; actions: Actions; protected_branches: string[] };
  policy_yaml: string;
  created_by: number | null;
  created_at: string | null;
}

export interface PolicyVersion {
  version: number;
  name: string;
  policy_hash: string;
  policy_yaml: string;
  created_by_name: string | null;
  created_at: string | null;
}

export interface PolicySummary {
  repository_id: number;
  name: string;
  version: number;
  is_default: boolean;
  policy_hash: string;
  protected_branches: string[];
  fail_open: boolean;
  exceptions_can_waive: string[];
  actions: Actions;
}

export interface PolicyValidation {
  valid: boolean;
  policy_hash: string | null;
  errors: { loc: (string | number)[]; msg: string; type: string }[];
}

export interface AuditEvent {
  id: number;
  actor_id: number | null;
  actor_name: string | null;
  event_type: string;
  object_type: string;
  object_id: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface SystemStatus {
  api_version: string;
  database: "ok";
  github_app_configured: boolean;
  webhook_configured: boolean;
  oauth_configured: boolean;
  default_retention_days: number;
  scanners: { tool: string; version: string; source: string | null; last_seen: string }[];
  webhook_deliveries_7d: Record<"processed" | "ignored" | "failed", number>;
}
