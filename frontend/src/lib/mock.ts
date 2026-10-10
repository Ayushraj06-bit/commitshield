// In-memory mock of the CommitShield API, so the UI runs without the backend (?mock).
// Data mirrors the real demo: scanning the "vulnerable-demo" branch of commitshield-demo/demo-repo.
import type {
  AuditEvent,
  DashboardSummary,
  Decision,
  Finding,
  FindingDetail,
  Page,
  PolicyException,
  PolicyVersion,
  RawScannerOutput,
  Repository,
  Scan,
  ScanDetail,
  Severity,
  SystemStatus,
  User,
} from "./types";

const DAY = 86_400_000;
const now = Date.now();
const iso = (msAgo: number) => new Date(now - msAgo).toISOString();

const ME: User = { id: 1, github_user_id: 1000001, name: "demo-admin", role: "admin", created_at: iso(40 * DAY) };
const USERS: User[] = [
  ME,
  { id: 2, github_user_id: 1000002, name: "priya", role: "maintainer", created_at: iso(30 * DAY) },
  { id: 3, github_user_id: 1000003, name: "arjun", role: "reviewer", created_at: iso(20 * DAY) },
  { id: 4, github_user_id: 1000004, name: "meera", role: "developer", created_at: iso(10 * DAY) },
];

const TOOL_VERSIONS = {
  semgrep: { version: "1.177.0", image: "pypi:semgrep==1.177.0" },
  gitleaks: { version: "8.30.1", image: "gitleaks_8.30.1_linux_x64.tar.gz@sha256:551f6fc8…" },
  "osv-scanner": { version: "2.6.0", image: "osv-scanner_linux_amd64@sha256:ca69b3d3…" },
};

const repos: Repository[] = [
  { id: 1, github_repo_id: 900000001, full_name: "commitshield-demo/demo-repo", default_branch: "main",
    has_ci_token: true, app_installed: true, retention_days: null, latest_scan_id: 106, latest_outcome: "BLOCK",
    latest_risk_score: 49, latest_scan_at: iso(0.1 * DAY) },
  { id: 2, github_repo_id: 900000002, full_name: "acme/payments-api", default_branch: "main", has_ci_token: true,
    app_installed: true, retention_days: 180, latest_scan_id: 205, latest_outcome: "WARN", latest_risk_score: 6,
    latest_scan_at: iso(0.6 * DAY) },
  { id: 3, github_repo_id: 900000003, full_name: "acme/web-frontend", default_branch: "main", has_ci_token: false,
    app_installed: false, retention_days: null, latest_scan_id: 303, latest_outcome: "PASS", latest_risk_score: 0,
    latest_scan_at: iso(1.4 * DAY) },
];

function scan(id: number, repo: number, sha: string, outcome: Scan["outcome"], risk: number, ago: number,
              pr: number | null, branch: string): Scan {
  return { id, repository_id: repo, commit_sha: sha.padEnd(40, "0"), scan_type: pr ? "pull_request" : "push",
           branch, base_branch: pr ? "main" : null, pr_number: pr, status: "completed", started_at: iso(ago),
           completed_at: iso(ago - 60_000), outcome, risk_score: risk };
}

const scans: Scan[] = [
  scan(106, 1, "e3b0c44298fc1c14", "BLOCK", 49, 0.1 * DAY, 7, "vulnerable-demo"),
  scan(105, 1, "9f86d081884c7d65", "PASS", 0, 1.1 * DAY, null, "main"),
  scan(104, 1, "2c26b46b68ffc68f", "WARN", 4, 2.3 * DAY, 6, "feature/lodash"),
  scan(103, 1, "fcde2b2edba56bf4", "PASS", 0, 3.2 * DAY, 5, "docs/readme"),
  scan(102, 1, "5feceb66ffc86f38", "BLOCK", 15, 5.5 * DAY, 4, "feature/export"),
  scan(101, 1, "6b86b273ff34fce1", "PASS", 0, 8 * DAY, null, "main"),
  scan(205, 2, "d4735e3a265e16ee", "WARN", 6, 0.6 * DAY, 31, "feat/refunds"),
  scan(204, 2, "4e07408562bedb8b", "PASS", 0, 2.8 * DAY, 30, "fix/timeouts"),
  scan(303, 3, "4b227777d4dd1fc6", "PASS", 0, 1.4 * DAY, 12, "chore/deps"),
];

const loc = (file: string, line: number) => ({ file_path: file, line_start: line, ecosystem: null, package: null,
  package_version: null, advisory_id: null, fixed_version: null });
const dep = (eco: string, pkg: string, version: string, advisory: string, fixed: string, file: string) => ({
  file_path: file, line_start: null, ecosystem: eco, package: pkg, package_version: version, advisory_id: advisory,
  fixed_version: fixed });

const findings: Finding[] = [
  { id: 1, scan_id: 106, fingerprint: "a1".repeat(32), source_tool: "gitleaks", rule_id: "github-pat",
    severity: "critical", original_severity: null, confidence: "high", ...loc("config.py", 2),
    message_redacted: "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access. Secret: ghp_****",
    status: "open" },
  { id: 2, scan_id: 106, fingerprint: "b2".repeat(32), source_tool: "osv-scanner", rule_id: "GHSA-8q59-q68h-6hv4",
    severity: "critical", original_severity: "9.8", confidence: null,
    ...dep("PyPI", "pyyaml", "5.3.1", "GHSA-8q59-q68h-6hv4", "5.4", "requirements.txt"),
    message_redacted: "pyyaml 5.3.1: Improper Input Validation in PyYAML", status: "open" },
  { id: 3, scan_id: 106, fingerprint: "c3".repeat(32), source_tool: "semgrep",
    rule_id: "commitshield.python.sql-string-building", severity: "high", original_severity: "ERROR", confidence: "high",
    ...loc("app.py", 20),
    message_redacted: "SQL query is built with string concatenation or formatting, so input can change the query (SQL injection).",
    status: "open" },
  { id: 4, scan_id: 106, fingerprint: "d4".repeat(32), source_tool: "semgrep",
    rule_id: "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true", severity: "high",
    original_severity: "ERROR", confidence: "medium", ...loc("app.py", 25),
    message_redacted: "Found 'subprocess' function 'run' with 'shell=True'. Use 'shell=False' instead.", status: "open" },
  { id: 5, scan_id: 106, fingerprint: "e5".repeat(32), source_tool: "semgrep",
    rule_id: "commitshield.javascript.eval-non-literal", severity: "high", original_severity: "ERROR",
    confidence: "high", ...loc("server.js", 12),
    message_redacted: "eval() runs a non-literal value as code; if an attacker controls it they can run arbitrary code.",
    status: "open" },
  { id: 6, scan_id: 106, fingerprint: "f6".repeat(32), source_tool: "osv-scanner", rule_id: "GHSA-35jh-r3h4-6jhm",
    severity: "high", original_severity: "8.1", confidence: null,
    ...dep("npm", "lodash", "4.17.15", "GHSA-35jh-r3h4-6jhm", "4.17.21", "package-lock.json"),
    message_redacted: "lodash 4.17.15: Command Injection in lodash", status: "open" },
  { id: 7, scan_id: 106, fingerprint: "a7".repeat(32), source_tool: "osv-scanner", rule_id: "GHSA-p6mc-m468-83gw",
    severity: "high", original_severity: "7.4", confidence: null,
    ...dep("npm", "lodash", "4.17.15", "GHSA-p6mc-m468-83gw", "4.17.19", "package-lock.json"),
    message_redacted: "lodash 4.17.15: Prototype Pollution in lodash", status: "open" },
  { id: 8, scan_id: 106, fingerprint: "b8".repeat(32), source_tool: "osv-scanner", rule_id: "GHSA-f23m-r3pf-42rh",
    severity: "medium", original_severity: "6.9", confidence: null,
    ...dep("npm", "lodash", "4.17.15", "GHSA-f23m-r3pf-42rh", "4.17.23", "package-lock.json"),
    message_redacted: "lodash 4.17.15: Prototype Pollution via array path bypass in _.unset and _.omit", status: "open" },
  { id: 9, scan_id: 106, fingerprint: "c9".repeat(32), source_tool: "osv-scanner", rule_id: "GHSA-29mw-wpgm-hmr9",
    severity: "medium", original_severity: "5.3", confidence: null,
    ...dep("npm", "lodash", "4.17.15", "GHSA-29mw-wpgm-hmr9", "4.17.21", "package-lock.json"),
    message_redacted: "lodash 4.17.15: Regular Expression Denial of Service (ReDoS) in lodash", status: "open" },
];

const SNIPPETS: Record<number, { start: number; lines: string[] }> = {
  1: { start: 1, lines: ["# FAKE credential for the CommitShield demo. It is not a real token.", 'GITHUB_TOKEN = "ghp_****"'] },
  3: { start: 18, lines: ["def find_user(name: str) -> list:", "    cursor = DB.cursor()",
                          "    cursor.execute(\"SELECT name, email FROM users WHERE name = '\" + name + \"'\")",
                          "    return cursor.fetchall()"] },
  4: { start: 23, lines: ["", "def ping(host: str) -> str:",
                          '    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True).stdout'] },
  5: { start: 10, lines: ['    if (url.pathname === "/calc") {', "      // VULNERABLE BRANCH: evaluates user input.",
                          '      res.end(String(eval(url.searchParams.get("expr"))));', "      return;"] },
};

const decision106: Decision = {
  scan_id: 106, repository: "commitshield-demo/demo-repo", commit_sha: "e3b0c44298fc1c14".padEnd(40, "0"),
  policy_name: "strict", policy_version: 2, policy_hash: "70eaf13a6046c2d95b1f0e7d2c1b9a8f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b",
  decision: "BLOCK", decisive_rule: "secret",
  decision_reasons: [
    { rule: "secret", effect: "BLOCK", finding_ids: [1],
      explanation: "1 secret (github-pat at config.py:2). Policy 'strict' sets BLOCK for secret findings on protected branch 'main'." },
    { rule: "severity.critical", effect: "BLOCK", finding_ids: [2],
      explanation: "1 critical-severity finding (pyyaml GHSA-8q59-q68h-6hv4). Policy 'strict' sets BLOCK for critical findings on protected branch 'main'." },
    { rule: "severity.high", effect: "BLOCK", finding_ids: [3, 4, 5, 6, 7],
      explanation: "5 high-severity findings (commitshield.python.sql-string-building at app.py:20; subprocess-shell-true at app.py:25; eval-non-literal at server.js:12; ...). Policy 'strict' sets BLOCK for high findings on protected branch 'main'." },
    { rule: "severity.medium", effect: "WARN", finding_ids: [8, 9],
      explanation: "2 medium-severity findings (lodash GHSA-f23m-r3pf-42rh; lodash GHSA-29mw-wpgm-hmr9). Policy 'strict' sets WARN for medium findings on protected branch 'main'." },
    { rule: "risk_score", effect: "INFO", finding_ids: [],
      explanation: "Risk score 49 = 2xcritical(10) + 5xhigh(5) + 2xmedium(2)." },
  ],
  counts_by_severity: { critical: 2, high: 5, medium: 2, low: 0, info: 0, unknown: 0 },
  risk_score: 49,
  scanner_statuses: Object.entries(TOOL_VERSIONS).map(([tool, v]) => ({ tool, status: "ok" as const,
    version: v.version, exit_code: tool === "osv-scanner" ? 1 : 0 })).sort((a, b) => a.tool.localeCompare(b.tool)),
  evaluated_at: iso(0.1 * DAY),
};

function decisionFor(s: Scan): Decision {
  if (s.id === 106) return decision106;
  const passed = s.outcome === "PASS";
  return {
    ...decision106, scan_id: s.id, commit_sha: s.commit_sha, decision: s.outcome ?? "PASS",
    repository: repos.find((r) => r.id === s.repository_id)!.full_name, risk_score: s.risk_score ?? 0,
    decisive_rule: passed ? null : s.outcome === "WARN" ? "severity.medium" : "severity.high",
    decision_reasons: passed
      ? [{ rule: "risk_score", effect: "INFO", finding_ids: [], explanation: "Risk score 0 = no judged findings." },
         { rule: "pass", effect: "PASS", finding_ids: [],
           explanation: "All required scanners succeeded and no finding matched a WARN or BLOCK rule." }]
      : [{ rule: s.outcome === "WARN" ? "severity.medium" : "severity.high", effect: s.outcome as "WARN" | "BLOCK",
           finding_ids: [], explanation: `Findings on ${s.branch}; see the scan for details.` }],
    counts_by_severity: { critical: 0, high: s.outcome === "BLOCK" ? 3 : 0, medium: s.outcome === "WARN" ? 3 : 0,
                          low: 0, info: 0, unknown: 0 },
    evaluated_at: s.started_at,
  };
}

/** Scanner output shaped like the real tools' JSON, built from the scan's mock findings. */
function rawOutputFor(s: Scan): RawScannerOutput[] {
  const own = (tool: Finding["source_tool"]) => findings.filter((f) => f.scan_id === s.id && f.source_tool === tool);
  const deps = own("osv-scanner");
  const stdout: Record<string, unknown> = {
    semgrep: { version: TOOL_VERSIONS.semgrep.version, errors: [], results: own("semgrep").map((f) => ({
      check_id: f.rule_id, path: f.file_path, start: { line: f.line_start },
      extra: { severity: f.original_severity, message: f.message_redacted } })) },
    gitleaks: own("gitleaks").map((f) => ({ RuleID: f.rule_id, File: f.file_path, StartLine: f.line_start,
                                            Match: 'GITHUB_TOKEN = "ghp_****"', Secret: "ghp_****", Entropy: 4.98 })),
    "osv-scanner": { results: deps.length ? [{ source: { path: "package-lock.json", type: "lockfile" },
      packages: deps.map((f) => ({ package: { name: f.package, version: f.package_version, ecosystem: f.ecosystem },
                                   vulnerabilities: [{ id: f.advisory_id, summary: f.message_redacted }] })) }] : [] },
  };
  const stderr: Record<string, string | null> = {
    semgrep: null,
    gitleaks: `INF scanned ~1964 bytes (1.96 KB) in 41.2ms\nWRN leaks found: ${own("gitleaks").length}\n`,
    "osv-scanner": "Scanning dir .\nScanned package-lock.json file and found 3 packages\nScanned requirements.txt file and found 1 package\n",
  };
  return ["semgrep", "gitleaks", "osv-scanner"].map((tool) => {
    const status = decisionFor(s).scanner_statuses.find((x) => x.tool === tool)!;
    return { tool, status: status.status, exit_code: status.exit_code ?? null,
             stdout: JSON.stringify(stdout[tool], null, 1), stderr: stderr[tool] };
  });
}

let exceptions: PolicyException[] = [
  { id: 1, fingerprint: "b8".repeat(32), repository_id: 1, summary: "GHSA-f23m-r3pf-42rh at lodash 4.17.15",
    reason: "_.unset/_.omit are not used with user-controlled paths; upgrade scheduled for next sprint.",
    severity: "medium", status: "pending", state: "pending", active: false, required_approvals: 1, approvals: 0,
    requested_by: 4, requested_by_name: "meera", approved_by: null, approved_by_name: null, second_approver_id: null,
    second_approver_name: null, expires_at: iso(-21 * DAY), created_at: iso(0.3 * DAY), decided_at: null },
  { id: 2, fingerprint: "d4".repeat(32), repository_id: 1,
    summary: "python.lang.security.audit.subprocess-shell-true at app.py:25",
    reason: "Host is validated against an allow-list before this call; tracked in SEC-142.", severity: "high",
    status: "pending", state: "awaiting_second_approval", active: false, required_approvals: 2, approvals: 1,
    requested_by: 4, requested_by_name: "meera", approved_by: 3, approved_by_name: "arjun", second_approver_id: null,
    second_approver_name: null, expires_at: iso(-14 * DAY), created_at: iso(1 * DAY), decided_at: null },
  { id: 3, fingerprint: "c9".repeat(32), repository_id: 2, summary: "GHSA-29mw-wpgm-hmr9 at lodash 4.17.15",
    reason: "ReDoS input path is internal-only; accepted until the dependency refresh.", severity: "medium",
    status: "approved", state: "active", active: true, required_approvals: 1, approvals: 1, requested_by: 2,
    requested_by_name: "priya", approved_by: 3, approved_by_name: "arjun", second_approver_id: null,
    second_approver_name: null, expires_at: iso(-30 * DAY), created_at: iso(6 * DAY), decided_at: iso(5.8 * DAY) },
  { id: 4, fingerprint: "e0".repeat(32), repository_id: 2, summary: "commitshield.python.sql-string-building at db.py:88",
    reason: "Legacy report query, table name only.", severity: "high", status: "approved", state: "expired",
    active: false, required_approvals: 2, approvals: 2, requested_by: 4, requested_by_name: "meera", approved_by: 3,
    approved_by_name: "arjun", second_approver_id: 2, second_approver_name: "priya", expires_at: iso(2 * DAY),
    created_at: iso(25 * DAY), decided_at: iso(24 * DAY) },
  { id: 5, fingerprint: "a1".repeat(32), repository_id: 1, summary: "github-pat at config.py:2",
    reason: "It's a test token.", severity: "critical", status: "rejected", state: "rejected", active: false,
    required_approvals: 2, approvals: 0, requested_by: 4, requested_by_name: "meera", approved_by: null,
    approved_by_name: null, second_approver_id: null, second_approver_name: null, expires_at: iso(-7 * DAY),
    created_at: iso(0.08 * DAY), decided_at: iso(0.05 * DAY) },
];

const audit: AuditEvent[] = [
  ["scan.ingested", "scan", "106", null, { decision: "BLOCK", policy: "strict@v2", risk_score: 49 }, 0.1],
  ["check_run.published", "scan", "106", null, { conclusion: "failure" }, 0.1],
  ["notification.pr_comment", "scan", "106", null, { pr_number: 7, decision: "BLOCK" }, 0.1],
  ["exception.rejected", "exception", "5", "arjun", { previous: "pending" }, 0.05],
  ["exception.requested", "exception", "1", "meera", { severity: "medium", required_approvals: 1 }, 0.3],
  ["exception.approved", "exception", "2", "arjun", { approval: "1/2", active: false }, 0.9],
  ["policy.updated", "repository", "1", "priya", { name: "strict", version: 2 }, 2],
  ["repository.ci_token_rotated", "repository", "1", "demo-admin", {}, 3],
  ["user.role_changed", "user", "3", "demo-admin", { previous: "developer", role: "reviewer" }, 4],
  ["auth.login", "user", "2", "priya", { created: false }, 4.5],
].map(([event_type, object_type, object_id, actor, metadata, daysAgo], i) => ({
  id: 500 - i, actor_id: actor ? USERS.find((u) => u.name === actor)!.id : null, actor_name: actor as string | null,
  event_type: event_type as string, object_type: object_type as string, object_id: object_id as string,
  metadata: metadata as Record<string, unknown>, created_at: iso((daysAgo as number) * DAY),
}));

const STRICT_YAML = `name: strict
description: Blocks secrets and critical findings everywhere, and high findings on protected branches unless an exception is approved. Missing or failed scanners block protected branches.
protected_branches:
- main
- master
- release/*
required_scanners:
- semgrep
- gitleaks
- osv-scanner
fail_open: false
unknown_severity_as: high
exceptions_can_waive:
- high
- medium
- low
- info
actions:
  secret:
    protected: BLOCK
    other: BLOCK
  critical:
    protected: BLOCK
    other: BLOCK
  high:
    protected: BLOCK
    other: WARN
  medium:
    protected: WARN
    other: WARN
  low:
    protected: PASS
    other: PASS
  info:
    protected: PASS
    other: PASS
risk_weights:
  critical: 10
  high: 5
  medium: 2
  low: 1
  info: 0
`;

let policyVersions: PolicyVersion[] = [
  { version: 2, name: "strict", policy_hash: "70eaf13a6046c2d95b1f0e7d2c1b9a8f", policy_yaml: STRICT_YAML,
    created_by_name: "priya", created_at: iso(2 * DAY) },
  { version: 1, name: "permissive", policy_hash: "ec1af307c98d44b2a1f0e9d8c7b6a5f4",
    policy_yaml: STRICT_YAML.replace("name: strict", "name: permissive").replace("fail_open: false", "fail_open: true")
      .replace(/critical:\n {4}protected: BLOCK\n {4}other: BLOCK/, "critical:\n    protected: WARN\n    other: WARN"),
    created_by_name: "priya", created_at: iso(3 * DAY) },
  { version: 0, name: "strict", policy_hash: "70eaf13a6046c2d95b1f0e7d2c1b9a8f", policy_yaml: STRICT_YAML,
    created_by_name: null, created_at: null },
];

function trend(): DashboardSummary["severity_trend"] {
  let seed = 7;
  const rand = () => ((seed = (seed * 9301 + 49297) % 233280) / 233280);
  return Array.from({ length: 30 }, (_, i) => {
    const date = new Date(now - (29 - i) * DAY).toISOString().slice(0, 10);
    const counts = { critical: Math.floor(rand() * 2.2), high: Math.floor(rand() * 6), medium: Math.floor(rand() * 7),
                     low: Math.floor(rand() * 4), info: Math.floor(rand() * 2), unknown: 0 } as Record<Severity, number>;
    return { date, counts };
  });
}

function page<T>(items: T[], query: URLSearchParams): Page<T> {
  const p = Number(query.get("page") ?? 1);
  const size = Number(query.get("page_size") ?? 50);
  return { items: items.slice((p - 1) * size, p * size), total: items.length, page: p, page_size: size };
}

function findingDetail(f: Finding): FindingDetail {
  const s = scans.find((x) => x.id === f.scan_id)!;
  return {
    ...f, remediation: f.package ? `Upgrade ${f.package} to ${f.fixed_version} or later.`
      : f.source_tool === "gitleaks" ? "Revoke and rotate this credential now (it is already exposed), remove it from the code and git history, and load it from a secret manager or environment variable."
      : "Reference: https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html",
    reference_url: f.advisory_id ? `https://osv.dev/vulnerability/${f.advisory_id}`
      : f.source_tool === "gitleaks" ? "https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml"
      : "https://semgrep.dev/r/" + f.rule_id,
    snippet: SNIPPETS[f.id] ?? null, source_ids: [f.advisory_id ?? `${f.rule_id}@${f.file_path}:${f.line_start}`],
    first_seen: iso(5.5 * DAY), last_seen: s.started_at, repository_id: s.repository_id,
    repository: repos.find((r) => r.id === s.repository_id)!.full_name, commit_sha: s.commit_sha,
    exception: [...exceptions].reverse().find((e) => e.fingerprint === f.fingerprint) ?? null,
  };
}

function decide(id: number, next: Partial<PolicyException>): PolicyException {
  exceptions = exceptions.map((e) => (e.id === id ? { ...e, ...next, decided_at: new Date().toISOString() } : e));
  return exceptions.find((e) => e.id === id)!;
}

function route(method: string, path: string, body: unknown): unknown {
  const url = new URL(path, "http://mock");
  const q = url.searchParams;
  const p = url.pathname;
  let m: RegExpMatchArray | null;

  if (p === "/api/auth/me") return ME;
  if (p === "/api/auth/logout") return undefined;
  if (p === "/api/dashboard/summary") {
    const live = scans;
    return {
      totals: { repositories: repos.length, scans: live.length, scans_30d: live.length, blocked_prs: 2,
                open_criticals: 2, open_findings: 11, pass_rate_30d: 0.556 },
      recent_scans: live.slice(0, 8).map((s) => ({ ...s, repository: repos.find((r) => r.id === s.repository_id)!.full_name })),
      severity_trend: trend(),
      outcomes_30d: { PASS: 5, WARN: 2, BLOCK: 2 },
      outcome_ratio_30d: { PASS: 0.556, WARN: 0.222, BLOCK: 0.222 },
      top_risky_repos: repos.filter((r) => r.latest_outcome).sort((a, b) => b.latest_risk_score! - a.latest_risk_score!)
        .map((r) => ({ repository_id: r.id, full_name: r.full_name, scan_id: r.latest_scan_id!,
                       outcome: r.latest_outcome!, risk_score: r.latest_risk_score! })),
    } satisfies DashboardSummary;
  }
  if (p === "/api/repositories") return page(repos, q);
  if ((m = p.match(/^\/api\/repositories\/(\d+)$/))) return repos.find((r) => r.id === +m![1]) ?? missing();
  if ((m = p.match(/^\/api\/repositories\/(\d+)\/scans$/))) return page(scans.filter((s) => s.repository_id === +m![1]), q);
  if ((m = p.match(/^\/api\/repositories\/(\d+)\/policy\/summary$/))) {
    return { repository_id: +m[1], name: "strict", version: 2, is_default: false, policy_hash: policyVersions[0].policy_hash,
             protected_branches: ["main", "master", "release/*"], fail_open: false,
             exceptions_can_waive: ["high", "medium", "low", "info"],
             actions: { secret: { protected: "BLOCK", other: "BLOCK" }, critical: { protected: "BLOCK", other: "BLOCK" },
                        high: { protected: "BLOCK", other: "WARN" }, medium: { protected: "WARN", other: "WARN" },
                        low: { protected: "PASS", other: "PASS" }, info: { protected: "PASS", other: "PASS" } } };
  }
  if ((m = p.match(/^\/api\/repositories\/(\d+)\/policy\/versions$/))) return policyVersions;
  if ((m = p.match(/^\/api\/repositories\/(\d+)\/policy$/))) {
    if (method === "PUT") {
      const yaml = String(body);
      const name = yaml.match(/^name:\s*(\S+)/m)?.[1] ?? "custom";
      const version = policyVersions[0].version + 1;
      policyVersions = [{ version, name, policy_hash: Math.random().toString(16).slice(2).padEnd(32, "0"),
                          policy_yaml: yaml, created_by_name: ME.name, created_at: new Date().toISOString() },
                        ...policyVersions];
    }
    const v = policyVersions[0];
    return { repository_id: +m[1], version: v.version, is_default: v.version === 0, policy_hash: v.policy_hash,
             policy: { name: v.name, description: "", actions: {}, protected_branches: [] }, policy_yaml: v.policy_yaml,
             created_by: 2, created_at: v.created_at };
  }
  if ((m = p.match(/^\/api\/repositories\/(\d+)\/ci-token$/))) {
    return { repository_id: +m[1], token: "cst_mock" + Math.random().toString(36).slice(2).padEnd(38, "x") };
  }
  if ((m = p.match(/^\/api\/repositories\/(\d+)\/settings$/))) {
    const repo = repos.find((r) => r.id === +m![1])!;
    repo.retention_days = (body as { retention_days: number | null }).retention_days;
    return repo;
  }
  if (p === "/api/policies/templates") {
    return [{ name: "strict", policy_yaml: STRICT_YAML }, { name: "permissive", policy_yaml: policyVersions.at(-2)!.policy_yaml }];
  }
  if (p === "/api/policies/validate") {
    const yaml = String(body);
    const ok = /^name:\s*[a-z0-9-]+/m.test(yaml) && /^actions:/m.test(yaml) && !/\bMAYBE\b/.test(yaml);
    return ok ? { valid: true, policy_hash: "mock" + yaml.length.toString(16).padStart(60, "0"), errors: [] }
      : { valid: false, policy_hash: null, errors: [{ loc: ["body", "actions"], msg: "Field required or invalid", type: "missing" }] };
  }
  if ((m = p.match(/^\/api\/scans\/(\d+)$/))) {
    const s = scans.find((x) => x.id === +m![1]) ?? missing();
    return { ...s, repository: repos.find((r) => r.id === s.repository_id)!.full_name, tool_versions: TOOL_VERSIONS,
             finding_count: findings.filter((f) => f.scan_id === s.id).length, decision: decisionFor(s) } satisfies ScanDetail;
  }
  if ((m = p.match(/^\/api\/scans\/(\d+)\/decision$/))) return decisionFor(scans.find((x) => x.id === +m![1]) ?? missing());
  if ((m = p.match(/^\/api\/scans\/(\d+)\/raw-output$/))) return rawOutputFor(scans.find((x) => x.id === +m![1]) ?? missing());
  if ((m = p.match(/^\/api\/scans\/(\d+)\/findings$/))) {
    const sev = q.getAll("severity");
    const list = findings.filter((f) => f.scan_id === +m![1] && (!sev.length || sev.includes(f.severity))
      && (!q.get("tool") || f.source_tool === q.get("tool")) && (!q.get("status") || f.status === q.get("status"))
      && (!q.get("file") || (f.file_path ?? "").startsWith(q.get("file")!)));
    return page(list, q);
  }
  if ((m = p.match(/^\/api\/scans\/(\d+)\/report$/))) {
    const s = scans.find((x) => x.id === +m![1])!;
    return { scan: s, decision: decisionFor(s), findings: findings.filter((f) => f.scan_id === s.id) };
  }
  if ((m = p.match(/^\/api\/findings\/(\d+)$/))) return findingDetail(findings.find((f) => f.id === +m![1]) ?? missing());
  if ((m = p.match(/^\/api\/findings\/(\d+)\/exceptions$/))) {
    const f = findings.find((x) => x.id === +m![1])!;
    const req = body as { reason: string; expires_at: string };
    const created: PolicyException = {
      id: Math.max(...exceptions.map((e) => e.id)) + 1, fingerprint: f.fingerprint, repository_id: 1,
      summary: `${f.rule_id} at ${f.package ? `${f.package} ${f.package_version}` : `${f.file_path}:${f.line_start}`}`,
      reason: req.reason, severity: f.severity, status: "pending", state: "pending", active: false,
      required_approvals: ["high", "critical"].includes(f.severity) ? 2 : 1, approvals: 0, requested_by: ME.id,
      requested_by_name: ME.name, approved_by: null, approved_by_name: null, second_approver_id: null,
      second_approver_name: null, expires_at: req.expires_at, created_at: new Date().toISOString(), decided_at: null };
    exceptions = [...exceptions, created];
    return created;
  }
  if (p === "/api/exceptions") {
    const state = q.get("state");
    return page([...exceptions].reverse().filter((e) => !state || e.state === state), q);
  }
  if ((m = p.match(/^\/api\/exceptions\/(\d+)\/(approve|reject|revoke)$/))) {
    const e = exceptions.find((x) => x.id === +m![1])!;
    if (m[2] === "reject") return decide(e.id, { status: "rejected", state: "rejected" });
    if (m[2] === "revoke") return decide(e.id, { status: "revoked", state: "revoked", active: false });
    const approvals = e.approvals + 1;
    const done = approvals >= e.required_approvals;
    return decide(e.id, { approvals, status: done ? "approved" : "pending", active: done,
                          state: done ? "active" : "awaiting_second_approval",
                          ...(e.approvals === 0 ? { approved_by: ME.id, approved_by_name: ME.name }
                                                : { second_approver_id: ME.id, second_approver_name: ME.name }) });
  }
  if (p === "/api/audit-events") {
    const type = q.get("event_type");
    return page(audit.filter((e) => !type || e.event_type.startsWith(type)), q);
  }
  if (p === "/api/users") return page(USERS, q);
  if ((m = p.match(/^\/api\/users\/(\d+)\/role$/))) {
    const user = USERS.find((u) => u.id === +m![1])!;
    user.role = (body as { role: User["role"] }).role;
    return user;
  }
  if (p === "/api/system/status") {
    return { api_version: "0.8.0 (mock)", database: "ok", github_app_configured: true, webhook_configured: true,
             oauth_configured: true, default_retention_days: 365,
             scanners: Object.entries(TOOL_VERSIONS).map(([tool, v]) => ({ tool, version: v.version, source: v.image ?? null,
                                                                           last_seen: iso(0.1 * DAY) })),
             webhook_deliveries_7d: { processed: 42, ignored: 7, failed: 1 } } satisfies SystemStatus;
  }
  if (p === "/api/system/retention/run") return { scans_deleted: 0, findings_deleted: 0 };
  return missing();
}

function missing(): never {
  throw Object.assign(new Error("Not found (mock)"), { status: 404 });
}

export async function mockRequest<T>(method: string, path: string, body: unknown): Promise<T> {
  await new Promise((resolve) => setTimeout(resolve, 350)); // long enough to see loading states
  return route(method, path, body) as T;
}
