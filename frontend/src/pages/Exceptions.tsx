import { AnimatePresence, motion } from "framer-motion";
import { Check, Clock, ShieldCheck, Undo2, X } from "lucide-react";
import { useState } from "react";
import { EXCEPTION_LABEL } from "../components/FindingDrawer";
import { useToast } from "../components/Toast";
import { Button, Card, EmptyState, ErrorState, PageHeader, SeverityBadge, SkeletonRows, Tabs, cx } from "../components/ui";
import { dateTime, timeAgo } from "../lib/format";
import { atLeast, useExceptionAction, useExceptions, useMe } from "../lib/queries";
import type { ExceptionState, PolicyException, Severity, User } from "../lib/types";

const TABS: { id: ExceptionState; label: string }[] = [
  { id: "pending", label: "Pending" },
  { id: "awaiting_second_approval", label: "Second approval" },
  { id: "active", label: "Active" },
  { id: "expired", label: "Expired" },
  { id: "rejected", label: "Rejected" },
  { id: "revoked", label: "Revoked" },
];

function Approvals({ e }: { e: PolicyException }) {
  return (
    <div className="flex items-center gap-1.5" aria-label={`${e.approvals} of ${e.required_approvals} approvals`}>
      {Array.from({ length: e.required_approvals }, (_, i) => (
        <motion.span key={i} className={cx("size-2.5 rounded-full", i < e.approvals ? "bg-pass" : "bg-line")}
                     initial={false} animate={{ scale: i < e.approvals ? [1.4, 1] : 1 }} transition={{ duration: 0.3 }} />
      ))}
      <span className="ml-1 text-xs text-muted">{e.approvals}/{e.required_approvals} approvals</span>
    </div>
  );
}

function blockedReason(e: PolicyException, me: User | undefined): string | null {
  if (!me || !atLeast(me, "reviewer")) return "Reviewers and above decide exceptions";
  if (e.requested_by === me.id) return "You can't decide your own request";
  if (e.approved_by === me.id) return "A second, different approver is needed";
  return null;
}

function ExceptionCard({ e, me }: { e: PolicyException; me: User | undefined }) {
  const action = useExceptionAction();
  const toast = useToast();
  const [done, setDone] = useState<"approve" | "reject" | null>(null);
  const blocked = blockedReason(e, me);
  const pending = e.state === "pending" || e.state === "awaiting_second_approval";
  const mine = !!me && e.requested_by === me.id;
  // Active: the requester or a reviewer can revoke. Pending: only the requester withdraws (reviewers reject).
  const canRevoke = (e.state === "active" && (mine || atLeast(me, "reviewer"))) || (pending && mine);

  const act = (kind: "approve" | "reject" | "revoke") => action.mutate({ id: e.id, action: kind }, {
    onSuccess: (updated) => {
      if (kind !== "revoke") setDone(kind);
      toast(kind === "approve"
        ? updated.active ? "Approved. The exception applies from the next scan." : "First approval recorded. A second approver is needed."
        : kind === "reject" ? "Exception rejected." : "Exception revoked.");
    },
    onError: (err) => toast(err.message, "error"),
  });

  return (
    <motion.li layout initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }}
               exit={{ opacity: 0, x: done === "reject" ? -40 : 40, transition: { duration: 0.25 } }}
               className="relative overflow-hidden rounded-[var(--radius-card)] border border-line bg-surface p-5">
      <AnimatePresence>
        {done && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }}
                      className={cx("absolute inset-0 z-10 grid place-items-center", done === "approve" ? "bg-pass/15" : "bg-block/15")}>
            <motion.span initial={{ scale: 0.4, opacity: 0 }} animate={{ scale: 1, opacity: 1 }} transition={{ type: "spring", stiffness: 400, damping: 18 }}
                         className={cx("grid size-14 place-items-center rounded-full", done === "approve" ? "bg-pass text-[#0B0F19]" : "bg-block text-white")}>
              {done === "approve" ? <Check size={28} aria-hidden /> : <X size={28} aria-hidden />}
            </motion.span>
          </motion.div>
        )}
      </AnimatePresence>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={e.severity as Severity} />
            <span className="text-xs text-muted">{EXCEPTION_LABEL[e.state]}</span>
          </div>
          <p className="mt-2 break-words font-mono text-[0.8125rem]">{e.summary}</p>
          <p className="mt-2 text-sm leading-relaxed">“{e.reason}”</p>
          <p className="mt-2 text-xs text-muted">
            Requested by {e.requested_by_name} {timeAgo(e.created_at)} ·{" "}
            <Clock size={12} className="inline" aria-hidden /> {e.expires_at > new Date().toISOString() ? "expires" : "expired"}{" "}
            <time title={dateTime(e.expires_at)}>{timeAgo(e.expires_at)}</time>
            {e.approved_by_name && <> · approved by {e.approved_by_name}{e.second_approver_name && ` and ${e.second_approver_name}`}</>}
          </p>
        </div>
        <Approvals e={e} />
      </div>
      {(pending || canRevoke) && (
        <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-4">
          {pending && !mine && (
            <>
              <Button variant="success" icon={<Check size={16} />} disabled={!!blocked || action.isPending} onClick={() => act("approve")}>
                Approve
              </Button>
              <Button variant="danger" icon={<X size={16} />} disabled={!!blocked || action.isPending} onClick={() => act("reject")}>
                Reject
              </Button>
              {blocked && <span className="text-xs text-muted">{blocked}</span>}
            </>
          )}
          {canRevoke && (
            <Button variant="ghost" icon={<Undo2 size={16} />} disabled={action.isPending} onClick={() => act("revoke")} className="ml-auto">
              {pending ? "Withdraw" : "Revoke"}
            </Button>
          )}
        </div>
      )}
    </motion.li>
  );
}

export function Exceptions() {
  const [state, setState] = useState<ExceptionState>("pending");
  const { data, isPending, error, refetch } = useExceptions(state);
  const { data: me } = useMe();

  return (
    <>
      <PageHeader title="Exceptions"
                  subtitle="Time-limited waivers for individual findings. High and critical need two approvers; expired ones stop applying on their own." />
      <Tabs<ExceptionState> label="Exception status" value={state} onChange={setState} tabs={TABS} />
      <div className="mt-6">
        {isPending ? <Card><SkeletonRows rows={3} /></Card>
          : error ? <ErrorState error={error} retry={() => refetch()} />
          : data.items.length === 0 ? (
            <Card>
              <EmptyState title={`No ${TABS.find((t) => t.id === state)!.label.toLowerCase()} exceptions`} icon={<ShieldCheck size={22} />}>
                Request one from a finding's detail panel on any scan.
              </EmptyState>
            </Card>
          ) : (
            <ul className="space-y-4">
              <AnimatePresence mode="popLayout">
                {data.items.map((e) => <ExceptionCard key={`${e.id}-${e.state}`} e={e} me={me} />)}
              </AnimatePresence>
            </ul>
          )}
      </div>
    </>
  );
}
