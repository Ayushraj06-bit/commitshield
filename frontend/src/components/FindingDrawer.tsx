import { AnimatePresence, motion } from "framer-motion";
import { ExternalLink, ShieldQuestion } from "lucide-react";
import { type FormEvent, useState } from "react";
import { dateTime, location, timeAgo } from "../lib/format";
import { useFinding, useRequestException } from "../lib/queries";
import type { ExceptionState } from "../lib/types";
import { Drawer } from "./Drawer";
import { useToast } from "./Toast";
import { Button, CodeSnippet, ErrorState, Field, Mono, SeverityBadge, SkeletonRows, inputClass } from "./ui";

export const EXCEPTION_LABEL: Record<ExceptionState, string> = {
  pending: "Pending review",
  awaiting_second_approval: "Awaiting second approval",
  active: "Active",
  expired: "Expired",
  rejected: "Rejected",
  revoked: "Revoked",
};

function RequestException({ findingId, twoApprovers }: { findingId: number; twoApprovers: boolean }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(14);
  const request = useRequestException();
  const toast = useToast();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const expiresAt = new Date(Date.now() + days * 86_400_000).toISOString();
    request.mutate({ findingId, reason, expiresAt }, {
      onSuccess: () => { toast("Exception requested. A reviewer will decide."); setOpen(false); },
      onError: (err) => toast(err.message, "error"),
    });
  };

  if (!open) {
    return <Button onClick={() => setOpen(true)} icon={<ShieldQuestion size={16} />}>Request an exception</Button>;
  }
  return (
    <motion.form onSubmit={submit} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }}
                 className="space-y-3 rounded-lg border border-line bg-raised p-4">
      <Field label="Justification" hint="At least 10 characters. Explain why the risk is acceptable for now.">
        <textarea className={inputClass} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} required minLength={10} />
      </Field>
      <Field label="Expires in" hint={twoApprovers ? "High/critical findings need two approvers." : "One reviewer approves."}>
        <select className={inputClass} value={days} onChange={(e) => setDays(Number(e.target.value))}>
          {[7, 14, 30, 60, 90].map((d) => <option key={d} value={d}>{d} days</option>)}
        </select>
      </Field>
      <div className="flex gap-2">
        <Button type="submit" variant="primary" disabled={request.isPending || reason.trim().length < 10}>Submit request</Button>
        <Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
      </div>
    </motion.form>
  );
}

export function FindingDrawer({ findingId, onClose }: { findingId: number | null; onClose: () => void }) {
  const { data: f, isPending, error, refetch } = useFinding(findingId);
  return (
    <Drawer open={findingId !== null} onClose={onClose} title={f ? f.rule_id.split(".").at(-1) : "Finding"}>
      <AnimatePresence mode="wait">
        {isPending ? <SkeletonRows rows={6} />
          : error ? <ErrorState error={error} retry={() => refetch()} />
          : (
            <motion.div key={f.id} initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-6 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={f.severity} />
                {f.original_severity && <span className="text-xs text-muted">tool said {f.original_severity}</span>}
                <span className="text-xs text-muted">· {f.source_tool}</span>
                {f.status !== "open" && <span className="text-xs font-medium text-accent-ink">· {f.status}</span>}
              </div>

              <p className="leading-relaxed">{f.message_redacted}</p>

              <section>
                <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-muted">Location</h3>
                <p><Mono>{location(f)}</Mono>{f.package && f.file_path && <span className="text-muted"> in <Mono>{f.file_path}</Mono></span>}</p>
                {f.snippet ? (
                  <div className="mt-3">
                    <CodeSnippet start={f.snippet.start} lines={f.snippet.lines} highlight={f.line_start}
                                 label={`${f.file_path} (secrets masked)`} />
                  </div>
                ) : !f.package && <p className="mt-2 text-xs text-muted">No code snippet was captured for this finding.</p>}
              </section>

              <section className="grid gap-4 *:min-w-0 sm:grid-cols-2">
                <div>
                  <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">Rule / advisory</h3>
                  <Mono className="break-all text-xs">{f.advisory_id ?? f.rule_id}</Mono>
                  {f.reference_url && (
                    <a href={f.reference_url} target="_blank" rel="noreferrer noopener"
                       className="mt-1 flex items-center gap-1 text-accent-ink hover:underline">
                      Reference <ExternalLink size={13} aria-hidden /><span className="sr-only">(opens in a new tab)</span>
                    </a>
                  )}
                </div>
                {f.package && (
                  <div>
                    <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">Fixed version</h3>
                    <p>{f.fixed_version ? <Mono>{f.fixed_version}</Mono> : "No fix published"}</p>
                  </div>
                )}
                <div>
                  <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">First seen</h3>
                  <p title={dateTime(f.first_seen)}>{timeAgo(f.first_seen)}</p>
                </div>
                <div>
                  <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-muted">Last seen</h3>
                  <p title={dateTime(f.last_seen)}>{timeAgo(f.last_seen)}</p>
                </div>
              </section>

              {f.remediation && (
                <section className="rounded-lg border border-pass/25 bg-pass/5 p-4">
                  <h3 className="mb-1 text-xs font-medium uppercase tracking-wide text-pass-ink">Remediation</h3>
                  <p className="break-words leading-relaxed [overflow-wrap:anywhere]">{f.remediation}</p>
                </section>
              )}

              <section>
                <h3 className="mb-2 text-xs font-medium uppercase tracking-wide text-muted">Exception</h3>
                {f.exception && ["pending", "awaiting_second_approval", "active"].includes(f.exception.state) ? (
                  <p>
                    <span className="font-medium">{EXCEPTION_LABEL[f.exception.state]}</span>
                    <span className="text-muted"> · requested by {f.exception.requested_by_name}, expires {timeAgo(f.exception.expires_at)}</span>
                  </p>
                ) : (
                  <>
                    {f.exception && <p className="mb-2 text-xs text-muted">Last exception: {EXCEPTION_LABEL[f.exception.state].toLowerCase()}.</p>}
                    <RequestException findingId={f.id} twoApprovers={["high", "critical"].includes(f.severity)} />
                  </>
                )}
              </section>

              <details className="text-xs text-muted">
                <summary className="cursor-pointer">Identifiers</summary>
                <p className="mt-2">Fingerprint <Mono className="break-all text-xs">{f.fingerprint}</Mono></p>
                <p className="mt-1">Source IDs <Mono className="break-all text-xs">{f.source_ids.join(", ")}</Mono></p>
              </details>
            </motion.div>
          )}
      </AnimatePresence>
    </Drawer>
  );
}
