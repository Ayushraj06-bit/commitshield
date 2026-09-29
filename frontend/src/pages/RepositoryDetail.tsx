import { motion } from "framer-motion";
import { FileCode2, GitBranch, GitPullRequest } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import {
  Button, Card, EmptyState, ErrorState, Mono, OutcomePill, PageHeader, Skeleton, SkeletonRows, cx,
} from "../components/ui";
import { dateTime, shortSha, timeAgo } from "../lib/format";
import { staggerItem, staggerParent } from "../lib/motion";
import { atLeast, useMe, usePolicySummary, useRepository, useRepositoryScans } from "../lib/queries";
import type { ActionEffect, Outcome } from "../lib/types";

const DOT: Record<Outcome, string> = { PASS: "bg-pass", WARN: "bg-warn", BLOCK: "bg-block" };
const EFFECT: Record<ActionEffect, string> = { BLOCK: "text-block-ink", WARN: "text-warn-ink", PASS: "text-pass-ink" };

function PolicySummaryCard({ repoId, canEdit }: { repoId: number; canEdit: boolean }) {
  const { data, isPending, error, refetch } = usePolicySummary(repoId);
  return (
    <Card title="Current policy" action={canEdit && (
      <Link to={`/repositories/${repoId}/policy`} className="text-sm text-accent-ink hover:underline">Edit policy</Link>
    )}>
      {isPending ? <Skeleton className="h-48" />
        : error ? <ErrorState error={error} retry={() => refetch()} />
        : (
          <div className="space-y-4 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-md bg-accent/15 px-2 py-0.5 font-semibold text-accent-ink">{data.name}</span>
              <span className="text-muted">v{data.version}{data.is_default && " (built-in default)"}</span>
              <Mono className="text-xs text-muted">{data.policy_hash.slice(0, 12)}</Mono>
            </div>
            <table className="w-full text-left">
              <caption className="sr-only">Effect of each rule</caption>
              <thead className="text-xs text-muted">
                <tr><th className="py-1 font-medium">Rule</th><th className="font-medium">Protected</th><th className="font-medium">Other</th></tr>
              </thead>
              <tbody>
                {Object.entries(data.actions).map(([rule, a]) => (
                  <tr key={rule} className="border-t border-line/70">
                    <td className="py-1.5 capitalize">{rule}</td>
                    <td className={cx("font-semibold", EFFECT[a.protected])}>{a.protected}</td>
                    <td className={cx("font-semibold", EFFECT[a.other])}>{a.other}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <dl className="space-y-1.5 text-xs text-muted">
              <div><dt className="inline">Protected branches: </dt><dd className="inline font-mono">{data.protected_branches.join(", ")}</dd></div>
              <div><dt className="inline">Missing scanners: </dt><dd className="inline">{data.fail_open ? "warn (fail open)" : "block protected branches (fail closed)"}</dd></div>
              <div><dt className="inline">Exceptions may waive: </dt><dd className="inline">{data.exceptions_can_waive.join(", ") || "nothing"}</dd></div>
            </dl>
          </div>
        )}
    </Card>
  );
}

export function RepositoryDetail() {
  const id = Number(useParams().id);
  const [page, setPage] = useState(1);
  const repo = useRepository(id);
  const scans = useRepositoryScans(id, page);
  const { data: me } = useMe();
  const navigate = useNavigate();

  if (repo.error) return <><PageHeader title="Repository" /><ErrorState error={repo.error} retry={() => repo.refetch()} /></>;

  return (
    <>
      <PageHeader
        title={repo.data?.full_name ?? <Skeleton className="h-8 w-72" />}
        subtitle={repo.data && <>Default branch <Mono>{repo.data.default_branch}</Mono> · last scan {timeAgo(repo.data.latest_scan_at)}</>}
        action={repo.data?.latest_scan_id && (
          <Button variant="primary" onClick={() => navigate(`/scans/${repo.data!.latest_scan_id}`)}>Open latest scan</Button>
        )}
      />
      <div className="grid gap-6 *:min-w-0 lg:grid-cols-3">
        <Card title="Scan history" className="lg:col-span-2">
          {scans.isPending ? <SkeletonRows rows={6} />
            : scans.error ? <ErrorState error={scans.error} retry={() => scans.refetch()} />
            : scans.data.items.length === 0 ? (
              <EmptyState title="No scans yet" icon={<FileCode2 size={22} />}>Open a pull request to trigger the first scan.</EmptyState>
            ) : (
              <>
                <motion.ol key={page} variants={staggerParent} initial="initial" animate="animate"
                           className="relative ml-2 border-l border-line">
                  {scans.data.items.map((s) => (
                    <motion.li key={s.id} variants={staggerItem} className="relative pb-5 pl-6 last:pb-0">
                      <span className={cx("absolute -left-[7px] top-2 size-3.5 rounded-full ring-4 ring-surface",
                                          s.outcome ? DOT[s.outcome] : "bg-line")} aria-hidden />
                      <Link to={`/scans/${s.id}`} className="block rounded-lg p-2 -m-2 hover:bg-raised">
                        <div className="flex flex-wrap items-center gap-2">
                          <OutcomePill outcome={s.outcome} />
                          <span className="font-medium">
                            {s.pr_number
                              ? <><GitPullRequest size={14} className="mr-1 inline" aria-hidden />PR #{s.pr_number}</>
                              : <><GitBranch size={14} className="mr-1 inline" aria-hidden />{s.branch}</>}
                          </span>
                          {s.status === "superseded" && <span className="text-xs text-muted">(superseded by a re-run)</span>}
                        </div>
                        <p className="mt-1 text-sm text-muted">
                          <Mono className="text-xs">{shortSha(s.commit_sha)}</Mono>
                          {s.pr_number && <> · {s.branch} → {s.base_branch}</>} · risk {s.risk_score ?? "-"} ·{" "}
                          <time dateTime={s.started_at} title={dateTime(s.started_at)}>{timeAgo(s.started_at)}</time>
                        </p>
                      </Link>
                    </motion.li>
                  ))}
                </motion.ol>
                {scans.data.total > scans.data.page_size && (
                  <div className="mt-4 flex justify-between text-sm">
                    <Button variant="ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Newer</Button>
                    <Button variant="ghost" disabled={page * scans.data.page_size >= scans.data.total}
                            onClick={() => setPage(page + 1)}>Older</Button>
                  </div>
                )}
              </>
            )}
        </Card>
        <PolicySummaryCard repoId={id} canEdit={atLeast(me, "maintainer")} />
      </div>
    </>
  );
}
