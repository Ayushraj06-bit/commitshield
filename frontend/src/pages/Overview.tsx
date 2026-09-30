import { motion } from "framer-motion";
import { Activity, ArrowRight, Flame, GitPullRequest, ShieldCheck } from "lucide-react";
import { Link, useNavigate } from "react-router";
import { DecisionDonut, SeverityTrend } from "../components/Charts";
import { DataTable } from "../components/DataTable";
import {
  Button, Card, EmptyState, ErrorState, Mono, OutcomePill, PageHeader, Skeleton, StatCard,
} from "../components/ui";
import { shortSha, timeAgo } from "../lib/format";
import { staggerParent } from "../lib/motion";
import { useDashboard } from "../lib/queries";
import type { RecentScan } from "../lib/types";

function OverviewSkeleton() {
  return (
    <div className="space-y-6" role="status" aria-label="Loading overview">
      <div className="grid gap-4 *:min-w-0 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-28" />)}
      </div>
      <div className="grid gap-4 *:min-w-0 lg:grid-cols-3">
        <Skeleton className="h-80 lg:col-span-2" />
        <Skeleton className="h-80" />
      </div>
      <Skeleton className="h-72" />
    </div>
  );
}

export function Overview() {
  const { data, isPending, error, refetch } = useDashboard();
  const navigate = useNavigate();

  if (isPending) return <><PageHeader title="Overview" /><OverviewSkeleton /></>;
  if (error) return <><PageHeader title="Overview" /><ErrorState error={error} retry={() => refetch()} /></>;

  const { totals } = data;
  const latestBlocked = data.recent_scans.find((s) => s.outcome === "BLOCK");

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="Security decisions across your repositories, last 30 days"
        action={latestBlocked && (
          <Button variant="primary" onClick={() => navigate(`/scans/${latestBlocked.id}`)} icon={<Flame size={16} />}>
            Review latest block
          </Button>
        )}
      />

      {totals.scans === 0 ? (
        <Card>
          <EmptyState title="No scans yet" icon={<ShieldCheck size={22} />}>
            Add the CommitShield workflow to a repository and open a pull request; its first decision will appear here.
            See docs/github-app-setup.md.
          </EmptyState>
        </Card>
      ) : (
        <motion.div variants={staggerParent} initial="initial" animate="animate" className="space-y-6">
          <div className="grid gap-4 *:min-w-0 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard label="Total scans" value={totals.scans} icon={<Activity size={20} />}
                      hint={`${totals.scans_30d} in the last 30 days`} />
            <StatCard label="Blocked PRs" value={totals.blocked_prs} icon={<GitPullRequest size={20} />}
                      tone={totals.blocked_prs ? "block" : "pass"} hint="Latest scan of the PR is BLOCK" />
            <StatCard label="Open criticals" value={totals.open_criticals} icon={<Flame size={20} />}
                      tone={totals.open_criticals ? "block" : "pass"} hint={`${totals.open_findings} open findings in total`} />
            <StatCard label="Pass rate" value={totals.pass_rate_30d * 100} icon={<ShieldCheck size={20} />}
                      tone="pass" format={(n) => `${Math.round(n)}%`} hint="PASS decisions, 30 days" />
          </div>

          <div className="grid gap-4 *:min-w-0 lg:grid-cols-3">
            <Card title="Findings by severity" className="lg:col-span-2">
              <SeverityTrend data={data.severity_trend} />
            </Card>
            <Card title="Decisions">
              <DecisionDonut outcomes={data.outcomes_30d} passRate={totals.pass_rate_30d} />
            </Card>
          </div>

          <div className="grid gap-4 *:min-w-0 lg:grid-cols-3">
            <Card title="Recent scans" className="lg:col-span-2"
                  action={<Link to="/repositories" className="text-sm text-accent-ink hover:underline">All repositories</Link>}>
              <DataTable<RecentScan>
                caption="Most recent scans"
                rows={data.recent_scans}
                rowKey={(s) => s.id}
                onRowClick={(s) => navigate(`/scans/${s.id}`)}
                columns={[
                  { header: "Decision", cell: (s) => <OutcomePill outcome={s.outcome} /> },
                  { header: "Repository", cell: (s) => <span className="font-medium">{s.repository}</span> },
                  { header: "Change", hideBelow: "md", cell: (s) => (
                    <span className="text-muted">{s.pr_number ? `PR #${s.pr_number}` : s.branch} · <Mono>{shortSha(s.commit_sha)}</Mono></span>
                  ) },
                  { header: "Risk", hideBelow: "sm", className: "tabular-nums", cell: (s) => s.risk_score ?? "-" },
                  { header: "When", cell: (s) => <span className="text-muted">{timeAgo(s.started_at)}</span> },
                ]}
              />
            </Card>
            <Card title="Top risky repositories">
              {data.top_risky_repos.length === 0 ? (
                <EmptyState title="Nothing risky" />
              ) : (
                <ol className="space-y-3">
                  {data.top_risky_repos.map((r) => {
                    const max = Math.max(...data.top_risky_repos.map((x) => x.risk_score), 1);
                    return (
                      <li key={r.repository_id}>
                        <Link to={`/scans/${r.scan_id}`} className="group block rounded-lg p-2 hover:bg-raised">
                          <div className="flex items-center justify-between gap-2 text-sm">
                            <span className="truncate font-medium">{r.full_name}</span>
                            <OutcomePill outcome={r.outcome} />
                          </div>
                          <div className="mt-2 flex items-center gap-2">
                            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-raised">
                              <motion.div className="h-full origin-left rounded-full bg-gradient-accent"
                                          initial={{ scaleX: 0 }} animate={{ scaleX: r.risk_score / max }}
                                          transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }} />
                            </div>
                            <span className="w-8 text-right text-xs tabular-nums text-muted">{r.risk_score}</span>
                            <ArrowRight size={14} className="text-muted opacity-0 transition group-hover:opacity-100" aria-hidden />
                          </div>
                        </Link>
                      </li>
                    );
                  })}
                </ol>
              )}
              <p className="mt-4 text-xs text-muted">
                Risk score = weighted sum of the judged findings in each repository's latest scan: CommitShield's own
                explainable metric, not an industry standard.
              </p>
            </Card>
          </div>
        </motion.div>
      )}
    </>
  );
}
