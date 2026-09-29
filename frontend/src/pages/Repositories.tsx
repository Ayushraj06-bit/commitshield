import { FolderGit2 } from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router";
import { DataTable } from "../components/DataTable";
import { Card, EmptyState, ErrorState, Mono, OutcomePill, PageHeader, SkeletonRows } from "../components/ui";
import { timeAgo } from "../lib/format";
import { useRepositories } from "../lib/queries";
import type { Repository } from "../lib/types";

export function Repositories() {
  const [page, setPage] = useState(1);
  const { data, isPending, error, refetch } = useRepositories(page);
  const navigate = useNavigate();

  return (
    <>
      <PageHeader title="Repositories" subtitle="Every repository CommitShield guards, with its latest decision" />
      <Card>
        {isPending ? <SkeletonRows rows={6} />
          : error ? <ErrorState error={error} retry={() => refetch()} />
          : data.items.length === 0 ? (
            <EmptyState title="No repositories yet" icon={<FolderGit2 size={22} />}>
              Install the CommitShield GitHub App on a repository (it registers automatically), or an admin can add one
              with POST /api/repositories.
            </EmptyState>
          ) : (
            <DataTable<Repository>
              caption="Repositories"
              rows={data.items}
              rowKey={(r) => r.id}
              onRowClick={(r) => navigate(`/repositories/${r.id}`)}
              page={{ page, pageSize: data.page_size, total: data.total, onPage: setPage }}
              columns={[
                { header: "Repository", cell: (r) => (
                  <div>
                    <p className="font-medium">{r.full_name}</p>
                    <p className="text-xs text-muted">default branch <Mono className="text-xs">{r.default_branch}</Mono></p>
                  </div>
                ) },
                { header: "Last decision", cell: (r) => <OutcomePill outcome={r.latest_outcome} /> },
                { header: "Risk", hideBelow: "sm", className: "tabular-nums", cell: (r) => r.latest_risk_score ?? "-" },
                { header: "Last scan", cell: (r) => <span className="text-muted">{timeAgo(r.latest_scan_at)}</span> },
                { header: "Integration", hideBelow: "md", cell: (r) => (
                  <span className="text-xs text-muted">
                    {r.app_installed ? "App installed" : "App not installed"} · {r.has_ci_token ? "CI token set" : "no CI token"}
                  </span>
                ) },
              ]}
            />
          )}
      </Card>
    </>
  );
}
