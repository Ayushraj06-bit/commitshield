import { Lock, ScrollText } from "lucide-react";
import { useState } from "react";
import { DataTable } from "../components/DataTable";
import { Card, EmptyState, ErrorState, FilterChips, Mono, PageHeader, SkeletonRows } from "../components/ui";
import { dateTime, timeAgo } from "../lib/format";
import { atLeast, useAudit, useMe } from "../lib/queries";
import type { AuditEvent } from "../lib/types";

const KINDS = ["scan.", "policy.", "exception.", "check_run.", "notification.", "repository.", "user.", "auth.", "report.", "retention."] as const;

function metadata(m: Record<string, unknown>): string {
  return Object.entries(m).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : String(v)}`).join("  ");
}

export function AuditLog() {
  const { data: me } = useMe();
  const allowed = atLeast(me, "reviewer");
  const [kind, setKind] = useState<(typeof KINDS)[number][]>([]);
  const [page, setPage] = useState(1);
  const { data, isPending, error, refetch } = useAudit({ event_type: kind[0], page }, allowed);

  if (!allowed) {
    return <Card><EmptyState title="Reviewers and above" icon={<Lock size={22} />}>The audit trail is visible to reviewers, maintainers and admins.</EmptyState></Card>;
  }

  return (
    <>
      <PageHeader title="Audit log" subtitle="Append-only record of every write: scans, decisions, policy edits, approvals, notifications. The database rejects edits and deletes." />
      <Card>
        <div className="mb-4">
          <FilterChips label="Event" options={KINDS} multiple={false} selected={kind}
                       onChange={(next) => { setKind(next); setPage(1); }} render={(k) => k.replace(".", "").replace("_", " ")} />
        </div>
        {isPending ? <SkeletonRows rows={8} />
          : error ? <ErrorState error={error} retry={() => refetch()} />
          : data.items.length === 0 ? <EmptyState title="No events" icon={<ScrollText size={22} />} />
          : (
            <DataTable<AuditEvent>
              caption="Audit events, newest first"
              rows={data.items}
              rowKey={(e) => e.id}
              page={{ page, pageSize: data.page_size, total: data.total, onPage: setPage }}
              columns={[
                { header: "When", cell: (e) => <time dateTime={e.created_at} title={dateTime(e.created_at)} className="whitespace-nowrap text-muted">{timeAgo(e.created_at)}</time> },
                { header: "Actor", cell: (e) => e.actor_name ?? <span className="text-muted">system</span> },
                { header: "Event", cell: (e) => <Mono className="text-xs">{e.event_type}</Mono> },
                { header: "Object", hideBelow: "sm", cell: (e) => <span className="text-muted">{e.object_type} #{e.object_id}</span> },
                { header: "Details", hideBelow: "lg", cell: (e) => (
                  <span className="line-clamp-2 max-w-md break-all font-mono text-xs text-muted" title={metadata(e.metadata)}>{metadata(e.metadata) || "-"}</span>
                ) },
              ]}
            />
          )}
      </Card>
    </>
  );
}
