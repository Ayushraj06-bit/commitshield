import { useQuery } from "@tanstack/react-query";
import { AnimatePresence, motion } from "framer-motion";
import { CheckCircle2, History, Lock, Save, XCircle } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router";
import { useToast } from "../components/Toast";
import {
  Button, Card, EmptyState, ErrorState, Mono, PageHeader, Skeleton, SkeletonRows, Tabs, cx, inputClass,
} from "../components/ui";
import { api } from "../lib/api";
import { diffLines } from "../lib/diff";
import { dateTime, timeAgo } from "../lib/format";
import { atLeast, useMe, usePolicy, usePolicyVersions, useRepository, useSavePolicy, validatePolicy } from "../lib/queries";
import type { PolicyValidation, PolicyVersion } from "../lib/types";

type Tab = "edit" | "history" | "compare";

const TAB_MOTION = {
  initial: { opacity: 0, y: 6 },
  animate: { opacity: 1, y: 0, transition: { duration: 0.18 } },
  exit: { opacity: 0, transition: { duration: 0.12 } },
};

function YamlEditor({ value, onChange, errorLines }: { value: string; onChange: (v: string) => void; errorLines: Set<number> }) {
  const gutter = useRef<HTMLDivElement>(null);
  const lines = value.split("\n").length;
  return (
    <div className="flex h-[32rem] overflow-hidden rounded-lg border border-line bg-canvas focus-within:border-accent">
      <div ref={gutter} className="select-none overflow-hidden border-r border-line py-3 text-right font-mono text-xs leading-6 text-muted" aria-hidden>
        {Array.from({ length: lines }, (_, i) => (
          <div key={i} className={cx("px-3", errorLines.has(i + 1) && "bg-block/15 text-block-ink")}>{i + 1}</div>
        ))}
      </div>
      <textarea
        aria-label="Policy YAML"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onScroll={(e) => { if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop; }}
        spellCheck={false}
        wrap="off"
        className="h-full flex-1 resize-none bg-transparent px-4 py-3 font-mono text-[0.8125rem] leading-6 text-ink outline-none"
      />
    </div>
  );
}

function DiffView({ before, after }: { before: PolicyVersion; after: PolicyVersion }) {
  const rows = useMemo(() => diffLines(before.policy_yaml, after.policy_yaml), [before, after]);
  const changed = rows.filter((r) => r.kind !== "same").length;
  const cell = "whitespace-pre px-3 font-mono text-[0.78rem] leading-6";
  return (
    <div>
      <p className="mb-3 text-sm text-muted">{changed ? `${changed} changed line${changed === 1 ? "" : "s"}` : "No differences"}</p>
      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="w-full min-w-[40rem] border-collapse">
          <caption className="sr-only">Differences between version {before.version} and version {after.version}</caption>
          <thead>
            <tr className="border-b border-line bg-raised text-left text-xs text-muted">
              <th className="w-1/2 px-3 py-2 font-medium">v{before.version} · {before.name}</th>
              <th className="w-1/2 border-l border-line px-3 py-2 font-medium">v{after.version} · {after.name}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i}>
                <td className={cx(cell, r.kind === "removed" && "bg-block/12 text-block-ink", r.kind === "added" && "bg-raised/50")}>
                  {r.kind !== "added" && <><span className="mr-3 inline-block w-6 text-right text-muted/60">{r.left}</span>{r.kind === "removed" ? "- " : "  "}{r.text}</>}
                </td>
                <td className={cx(cell, "border-l border-line", r.kind === "added" && "bg-pass/12 text-pass-ink", r.kind === "removed" && "bg-raised/50")}>
                  {r.kind !== "removed" && <><span className="mr-3 inline-block w-6 text-right text-muted/60">{r.right}</span>{r.kind === "added" ? "+ " : "  "}{r.text}</>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function PolicyEditor() {
  const id = Number(useParams().id);
  const { data: me } = useMe();
  const allowed = atLeast(me, "maintainer");
  const repo = useRepository(id);
  const policy = usePolicy(id, allowed);
  const versions = usePolicyVersions(id, allowed);
  const templates = useQuery({
    queryKey: ["templates"],
    queryFn: () => api<{ name: string; policy_yaml: string }[]>("/api/policies/templates"),
    enabled: allowed,
  });
  const save = useSavePolicy(id);
  const toast = useToast();

  const [tab, setTab] = useState<Tab>("edit");
  const [draft, setDraft] = useState<string | null>(null);
  const [validation, setValidation] = useState<PolicyValidation | null>(null);
  const [compare, setCompare] = useState<[number, number] | null>(null);
  const text = draft ?? policy.data?.policy_yaml ?? "";
  const dirty = draft !== null && draft !== policy.data?.policy_yaml;

  useEffect(() => {
    if (!dirty) return setValidation(null);
    const t = setTimeout(() => {
      validatePolicy(text).then(setValidation).catch((e: Error) =>
        setValidation({ valid: false, policy_hash: null, errors: [{ loc: ["body"], msg: e.message, type: "request" }] }));
    }, 400);
    return () => clearTimeout(t);
  }, [text, dirty]);

  const errorLines = useMemo(() => new Set(
    (validation?.errors ?? []).map((e) => Number(e.msg.match(/line (\d+)/)?.[1])).filter(Boolean),
  ), [validation]);

  if (!allowed) {
    return (
      <Card>
        <EmptyState title="Maintainers only" icon={<Lock size={22} />}
                    action={<Link to={`/repositories/${id}`} className="text-sm text-accent-ink hover:underline">Back to repository</Link>}>
          Viewing and editing the full policy needs the maintainer role. The repository page shows a summary of the current rules.
        </EmptyState>
      </Card>
    );
  }
  if (policy.error) return <ErrorState error={policy.error} retry={() => policy.refetch()} />;

  const list = versions.data ?? [];
  const pair = compare ?? (list.length >= 2 ? [list[1].version, list[0].version] as [number, number] : null);
  const pick = (v: number) => list.find((x) => x.version === v);

  const onSave = () => save.mutate(text, {
    onSuccess: (saved) => { setDraft(null); toast(`Saved as version ${saved.version}. The next scan uses it.`); },
    onError: (e) => toast(e.message, "error"),
  });

  return (
    <>
      <PageHeader
        title="Policy"
        subtitle={<>{repo.data?.full_name ?? "…"} · current version {policy.data ? <>v{policy.data.version} <Mono className="text-xs">{policy.data.policy_hash.slice(0, 12)}</Mono></> : "…"}</>}
        action={tab === "edit" && (
          <Button variant="primary" icon={<Save size={16} />} onClick={onSave}
                  disabled={!dirty || !validation?.valid || save.isPending}>
            {save.isPending ? "Saving…" : "Save new version"}
          </Button>
        )}
      />
      <Tabs<Tab> label="Policy views" value={tab} onChange={setTab}
                 tabs={[{ id: "edit", label: "Edit" }, { id: "history", label: `History (${list.length})` }, { id: "compare", label: "Compare" }]} />

      <div className="mt-6">
        <AnimatePresence mode="wait">
          {/* Variant labels (not plain objects) so child Cards inherit "animate" and don't stay hidden. */}
          <motion.div key={tab} variants={TAB_MOTION} initial="initial" animate="animate" exit="exit">
            {tab === "edit" && (
              <div className="grid gap-6 *:min-w-0 lg:grid-cols-3">
                <div className="lg:col-span-2">
                  {policy.isPending ? <Skeleton className="h-[32rem]" /> : <YamlEditor value={text} onChange={setDraft} errorLines={errorLines} />}
                </div>
                <div className="space-y-4">
                  <Card title="Validation">
                    <div aria-live="polite">
                      {!dirty ? <p className="text-sm text-muted">Edit the YAML to validate a new version. Nothing is saved until you press Save.</p>
                        : !validation ? <p className="text-sm text-muted">Validating…</p>
                        : validation.valid ? (
                          <p className="flex items-start gap-2 text-sm text-pass-ink">
                            <CheckCircle2 size={18} className="shrink-0" aria-hidden />
                            <span>Valid. It will be saved with hash <Mono className="text-xs">{validation.policy_hash?.slice(0, 16)}</Mono>.</span>
                          </p>
                        ) : (
                          <ul className="space-y-2 text-sm text-block-ink">
                            {validation.errors.map((e, i) => (
                              <li key={i} className="flex items-start gap-2">
                                <XCircle size={16} className="mt-0.5 shrink-0" aria-hidden />
                                <span><Mono className="text-xs text-block-ink">{e.loc.slice(1).join(".") || "yaml"}</Mono> {e.msg}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                    </div>
                  </Card>
                  <Card title="Start from a template">
                    <div className="flex flex-wrap gap-2">
                      {(templates.data ?? []).map((t) => (
                        <Button key={t.name} onClick={() => setDraft(t.policy_yaml)}>{t.name}</Button>
                      ))}
                      {dirty && <Button variant="ghost" onClick={() => setDraft(null)}>Discard changes</Button>}
                    </div>
                    <p className="mt-3 text-xs text-muted">Rule precedence and field meanings: policies/README.md.</p>
                  </Card>
                </div>
              </div>
            )}

            {tab === "history" && (
              <Card>
                {versions.isPending ? <SkeletonRows /> : versions.error ? <ErrorState error={versions.error} /> : (
                  <ol className="divide-y divide-line">
                    {list.map((v, i) => (
                      <li key={v.version} className="flex flex-wrap items-center justify-between gap-3 py-3">
                        <div>
                          <p className="font-medium">
                            v{v.version} · {v.name}
                            {i === 0 && <span className="ml-2 rounded bg-accent/15 px-1.5 py-0.5 text-xs text-accent-ink">current</span>}
                            {v.version === 0 && <span className="ml-2 text-xs text-muted">built-in template</span>}
                          </p>
                          <p className="text-xs text-muted">
                            {v.created_by_name ? <>by {v.created_by_name} · <time title={dateTime(v.created_at)}>{timeAgo(v.created_at)}</time> · </> : null}
                            <Mono className="text-xs">{v.policy_hash.slice(0, 12)}</Mono>
                          </p>
                        </div>
                        {i > 0 && (
                          <Button icon={<History size={14} />} onClick={() => { setCompare([v.version, list[0].version]); setTab("compare"); }}>
                            Compare with current
                          </Button>
                        )}
                      </li>
                    ))}
                  </ol>
                )}
              </Card>
            )}

            {tab === "compare" && (
              <Card>
                {!pair ? <EmptyState title="Only one version so far">Save a new version to compare.</EmptyState> : (
                  <>
                    <div className="mb-4 flex flex-wrap items-end gap-3">
                      {(["From", "To"] as const).map((label, side) => (
                        <label key={label} className="text-sm">
                          <span className="mb-1 block text-muted">{label}</span>
                          <select className={cx(inputClass, "w-56")} value={pair[side]}
                                  onChange={(e) => { const next = [...pair] as [number, number]; next[side] = Number(e.target.value); setCompare(next); }}>
                            {list.map((v) => <option key={v.version} value={v.version}>v{v.version} · {v.name}</option>)}
                          </select>
                        </label>
                      ))}
                    </div>
                    {pick(pair[0]) && pick(pair[1]) && <DiffView before={pick(pair[0])!} after={pick(pair[1])!} />}
                  </>
                )}
              </Card>
            )}
          </motion.div>
        </AnimatePresence>
      </div>
    </>
  );
}
