import { CheckCircle2, Copy, KeyRound, Play, XCircle } from "lucide-react";
import { useState } from "react";
import { DataTable } from "../components/DataTable";
import { useToast } from "../components/Toast";
import { Button, Card, ErrorState, Mono, PageHeader, SkeletonRows, cx, inputClass } from "../components/ui";
import { timeAgo } from "../lib/format";
import {
  atLeast, useChangeRole, useMe, useRepositories, useRotateToken, useRunRetention, useSystemStatus, useUpdateRetention, useUsers,
} from "../lib/queries";
import type { Repository, Role, User } from "../lib/types";

function Flag({ ok, label }: { ok: boolean; label: string }) {
  return (
    <li className="flex items-center justify-between gap-3 py-2 text-sm">
      <span>{label}</span>
      <span className={cx("flex items-center gap-1.5 text-xs font-medium", ok ? "text-pass-ink" : "text-muted")}>
        {ok ? <CheckCircle2 size={15} aria-hidden /> : <XCircle size={15} aria-hidden />}
        {ok ? "configured" : "not configured"}
      </span>
    </li>
  );
}

function SystemHealth() {
  const { data, isPending, error, refetch } = useSystemStatus();
  if (isPending) return <Card title="System health"><SkeletonRows rows={4} /></Card>;
  if (error) return <Card title="System health"><ErrorState error={error} retry={() => refetch()} /></Card>;
  const d = data.webhook_deliveries_7d;
  return (
    <>
      <Card title="System health">
        <ul className="divide-y divide-line">
          <li className="flex justify-between py-2 text-sm"><span>API</span><span className="text-muted">v{data.api_version} · database {data.database}</span></li>
          <Flag ok={data.github_app_configured} label="GitHub App (check runs, PR comments)" />
          <Flag ok={data.webhook_configured} label="Webhook signature secret" />
          <Flag ok={data.oauth_configured} label="GitHub sign-in (OAuth)" />
          <li className="flex justify-between py-2 text-sm">
            <span>Webhook deliveries, 7 days</span>
            <span className="text-muted">{d.processed} processed · {d.ignored} ignored · <span className={d.failed ? "text-block-ink" : ""}>{d.failed} failed</span></span>
          </li>
        </ul>
      </Card>
      <Card title="Scanner versions (as reported by recent CI runs)">
        {data.scanners.length === 0 ? <p className="text-sm text-muted">No scans yet.</p> : (
          <ul className="divide-y divide-line text-sm">
            {data.scanners.map((s) => (
              <li key={s.tool} className="flex flex-wrap items-center justify-between gap-2 py-2">
                <span className="font-medium">{s.tool} <Mono className="ml-1 text-xs">{s.version}</Mono></span>
                <span className="max-w-full truncate text-xs text-muted" title={s.source ?? ""}>seen {timeAgo(s.last_seen)}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}

function RepositorySettings({ isAdmin, defaultDays }: { isAdmin: boolean; defaultDays: number }) {
  const { data, isPending, error, refetch } = useRepositories();
  const rotate = useRotateToken();
  const retention = useUpdateRetention();
  const run = useRunRetention();
  const toast = useToast();
  const [token, setToken] = useState<{ repo: string; value: string } | null>(null);
  const [days, setDays] = useState<Record<number, string>>({});

  const issue = (r: Repository) => {
    if (r.has_ci_token && !window.confirm(`Rotate the CI token for ${r.full_name}? The current token stops working immediately.`)) return;
    rotate.mutate(r.id, {
      onSuccess: (res) => setToken({ repo: r.full_name, value: res.token }),
      onError: (e) => toast(e.message, "error"),
    });
  };
  const saveDays = (r: Repository) => {
    const raw = days[r.id]?.trim() ?? "";
    retention.mutate({ repoId: r.id, days: raw ? Number(raw) : null }, {
      onSuccess: () => toast(`Retention for ${r.full_name} saved`),
      onError: (e) => toast(e.message, "error"),
    });
  };

  return (
    <Card title="Repositories: CI tokens & retention"
          action={isAdmin && (
            <Button icon={<Play size={14} />} disabled={run.isPending}
                    onClick={() => run.mutate(undefined, {
                      onSuccess: (r) => toast(`Retention applied: ${r.scans_deleted} scans and ${r.findings_deleted} findings deleted`),
                      onError: (e) => toast(e.message, "error"),
                    })}>
              Run retention now
            </Button>
          )}>
      {token && (
        <div role="alert" className="mb-4 rounded-lg border border-warn/40 bg-warn/10 p-4 text-sm">
          <p className="font-medium text-warn-ink">New CI token for {token.repo}: copy it now, it won't be shown again.</p>
          <div className="mt-2 flex items-center gap-2">
            <Mono className="flex-1 break-all rounded bg-canvas px-2 py-1 text-xs">{token.value}</Mono>
            <Button icon={<Copy size={14} />} onClick={() => navigator.clipboard.writeText(token.value).then(() => toast("Copied"))}>Copy</Button>
          </div>
          <p className="mt-2 text-xs text-muted">Store it as the COMMITSHIELD_TOKEN secret in the repository's Actions settings.</p>
          <Button variant="ghost" className="mt-2" onClick={() => setToken(null)}>Done</Button>
        </div>
      )}
      {isPending ? <SkeletonRows /> : error ? <ErrorState error={error} retry={() => refetch()} /> : (
        <DataTable<Repository>
          caption="Repository settings"
          rows={data.items}
          rowKey={(r) => r.id}
          columns={[
            { header: "Repository", cell: (r) => <span className="font-medium">{r.full_name}</span> },
            { header: "CI token", cell: (r) => (
              <div className="flex items-center gap-2">
                <span className={cx("text-xs", r.has_ci_token ? "text-pass-ink" : "text-muted")}>{r.has_ci_token ? "set" : "none"}</span>
                {isAdmin && <Button variant="ghost" icon={<KeyRound size={14} />} onClick={() => issue(r)} disabled={rotate.isPending}>
                  {r.has_ci_token ? "Rotate" : "Issue"}</Button>}
              </div>
            ) },
            { header: "Retention (days)", cell: (r) => isAdmin ? (
              <div className="flex items-center gap-2">
                <input aria-label={`Retention days for ${r.full_name}`} type="number" min={7} max={3650}
                       className={cx(inputClass, "w-24")} placeholder={`${defaultDays}`}
                       value={days[r.id] ?? r.retention_days ?? ""} onChange={(e) => setDays({ ...days, [r.id]: e.target.value })} />
                <Button variant="ghost" onClick={() => saveDays(r)} disabled={retention.isPending}>Save</Button>
              </div>
            ) : <span className="text-muted">{r.retention_days ?? `${defaultDays} (default)`}</span> },
            { header: "GitHub App", hideBelow: "md", cell: (r) => <span className="text-xs text-muted">{r.app_installed ? "installed" : "not installed"}</span> },
          ]}
        />
      )}
      <p className="mt-4 text-xs text-muted">
        Retention deletes old scans and their findings (each repository's latest scan is always kept). Audit events are never deleted.
      </p>
    </Card>
  );
}

function UsersAndRoles({ me }: { me: User }) {
  const { data, isPending, error, refetch } = useUsers(true);
  const change = useChangeRole();
  const toast = useToast();
  return (
    <Card title="Users & roles">
      {isPending ? <SkeletonRows /> : error ? <ErrorState error={error} retry={() => refetch()} /> : (
        <DataTable<User>
          caption="Users"
          rows={data.items}
          rowKey={(u) => u.id}
          columns={[
            { header: "User", cell: (u) => <span className="font-medium">{u.name}</span> },
            { header: "GitHub ID", hideBelow: "sm", cell: (u) => <Mono className="text-xs">{u.github_user_id}</Mono> },
            { header: "Role", cell: (u) => (
              <select aria-label={`Role for ${u.name}`} className={cx(inputClass, "w-36")} value={u.role} disabled={u.id === me.id || change.isPending}
                      onChange={(e) => change.mutate({ userId: u.id, role: e.target.value as Role }, {
                        onSuccess: () => toast(`${u.name} is now ${e.target.value}`),
                        onError: (err) => toast(err.message, "error"),
                      })}>
                {(["developer", "reviewer", "maintainer", "admin"] as Role[]).map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
            ) },
            { header: "Joined", hideBelow: "md", cell: (u) => <span className="text-muted">{timeAgo(u.created_at)}</span> },
          ]}
        />
      )}
    </Card>
  );
}

export function Settings() {
  const { data: me } = useMe();
  const { data: status } = useSystemStatus();
  const isAdmin = atLeast(me, "admin");
  return (
    <>
      <PageHeader title="Settings" subtitle={isAdmin ? "System health, CI tokens, retention and roles" : "System health (admins manage tokens, retention and roles)"} />
      <div className="grid gap-6 *:min-w-0 lg:grid-cols-2">
        <div className="space-y-6"><SystemHealth /></div>
        <div className="space-y-6">
          {isAdmin && me && <UsersAndRoles me={me} />}
        </div>
      </div>
      <div className="mt-6"><RepositorySettings isAdmin={isAdmin} defaultDays={status?.default_retention_days ?? 365} /></div>
    </>
  );
}
