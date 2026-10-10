import { motion } from "framer-motion";
import { AlertOctagon, AlertTriangle, CheckCircle2, Download, FileText, Info, Search } from "lucide-react";
import { type RefObject, useEffect, useRef, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { DataTable } from "../components/DataTable";
import { DecisionBadge } from "../components/DecisionBadge";
import { FindingDrawer } from "../components/FindingDrawer";
import { Pipeline } from "../components/Pipeline";
import { RawOutput } from "../components/RawOutput";
import { useToast } from "../components/Toast";
import {
  Button, Card, EmptyState, ErrorState, FilterChips, Mono, PageHeader, SeverityBadge, Skeleton, SkeletonRows, cx,
  inputClass,
} from "../components/ui";
import { download } from "../lib/api";
import { RULE_LABELS, SEVERITIES, dateTime, location, ruleName, shortSha, timeAgo } from "../lib/format";
import { staggerItem, staggerParent } from "../lib/motion";
import { type FindingFilters, useFindings, useScan } from "../lib/queries";
import type { Effect, Finding, Reason, ScanDetail as Scan, Severity } from "../lib/types";

const TOOLS = ["semgrep", "gitleaks", "osv-scanner"] as const;
const STATUSES = ["open", "excepted"] as const;
const EFFECT_ICON: Record<Effect, { icon: typeof Info; className: string }> = {
  BLOCK: { icon: AlertOctagon, className: "text-block-ink" },
  WARN: { icon: AlertTriangle, className: "text-warn-ink" },
  PASS: { icon: CheckCircle2, className: "text-pass-ink" },
  INFO: { icon: Info, className: "text-muted" },
};

/** The findings a decision reason refers to, expressed as table filters. */
function filtersFor(reason: Reason): Partial<FindingFilters> | null {
  if (!reason.finding_ids.length) return null;
  if (reason.rule === "secret") return { tool: "gitleaks" };
  if (reason.rule === "exceptions") return { status: "excepted" };
  if (reason.rule.startsWith("severity.")) return { severity: [reason.rule.split(".")[1]] };
  return null;
}

function WhyPanel({ scan, onShow }: { scan: Scan; onShow: (f: Partial<FindingFilters>) => void }) {
  const d = scan.decision!;
  return (
    <Card title="Why this decision">
      <p className="mb-4 text-sm text-muted">
        Policy <span className="font-medium text-ink">{d.policy_name}</span> v{d.policy_version}{" "}
        (<Mono className="text-xs">{d.policy_hash.slice(0, 12)}</Mono>) judged each finding by the first matching rule.
        {d.decisive_rule && <> The decision came from <span className="font-medium text-ink">{RULE_LABELS[d.decisive_rule] ?? d.decisive_rule}</span>.</>}
      </p>
      <motion.ul variants={staggerParent} initial="initial" animate="animate" className="space-y-3">
        {d.decision_reasons.map((r) => {
          const { icon: Icon, className } = EFFECT_ICON[r.effect];
          const filters = filtersFor(r);
          return (
            <motion.li key={r.rule} variants={staggerItem}
                       className={cx("flex gap-3 rounded-lg border p-3", r.rule === d.decisive_rule ? "border-block/40 bg-block/5" : "border-line")}>
              <Icon size={18} className={cx("mt-0.5 shrink-0", className)} aria-hidden />
              <div className="min-w-0 text-sm">
                <p className="font-medium">
                  {RULE_LABELS[r.rule] ?? r.rule} <span className={cx("ml-1 text-xs font-semibold", className)}>{r.effect}</span>
                </p>
                <p className="mt-0.5 leading-relaxed text-muted">{r.explanation}</p>
                {filters && (
                  <button type="button" onClick={() => onShow(filters)} className="mt-1.5 text-xs font-medium text-accent-ink hover:underline">
                    Show {r.finding_ids.length} finding{r.finding_ids.length === 1 ? "" : "s"}
                  </button>
                )}
              </div>
            </motion.li>
          );
        })}
      </motion.ul>
    </Card>
  );
}

const EMPTY_FILTERS: FindingFilters = { severity: [], page: 1 };

function FindingsCard({ scanId, filters, setFilters, onOpen, anchor }:
  { scanId: number; filters: FindingFilters; setFilters: (f: FindingFilters) => void; onOpen: (id: number) => void;
    anchor: RefObject<HTMLDivElement | null> }) {
  const [file, setFile] = useState(filters.file ?? "");
  useEffect(() => { // debounce the file filter
    const t = setTimeout(() => { if ((filters.file ?? "") !== file) setFilters({ ...filters, file: file || undefined, page: 1 }); }, 300);
    return () => clearTimeout(t);
  }, [file, filters, setFilters]);
  const { data, isPending, error, refetch, isFetching } = useFindings(scanId, filters);
  const active = filters.severity.length || filters.tool || filters.status || filters.file;

  return (
    <div ref={anchor} className="scroll-mt-24">
      <Card title={<>Findings {data && <span className="ml-1 text-muted">({data.total})</span>}</>}
            action={active ? <Button variant="ghost" onClick={() => { setFile(""); setFilters(EMPTY_FILTERS); }}>Clear filters</Button> : undefined}>
        <div className="mb-4 space-y-3">
          <FilterChips<Severity> label="Severity" options={SEVERITIES} selected={filters.severity as Severity[]}
                                 onChange={(severity) => setFilters({ ...filters, severity, page: 1 })} />
          <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
            <FilterChips label="Tool" options={TOOLS} multiple={false} selected={filters.tool ? [filters.tool as (typeof TOOLS)[number]] : []}
                         onChange={([tool]) => setFilters({ ...filters, tool, page: 1 })} />
            <FilterChips label="Status" options={STATUSES} multiple={false}
                         selected={filters.status ? [filters.status as (typeof STATUSES)[number]] : []}
                         onChange={([status]) => setFilters({ ...filters, status, page: 1 })} />
            <label className="relative min-w-48 flex-1">
              <span className="sr-only">Filter by file path prefix</span>
              <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted" aria-hidden />
              <input className={cx(inputClass, "pl-8 font-mono")} placeholder="File path prefix, e.g. app/" value={file}
                     onChange={(e) => setFile(e.target.value)} />
            </label>
          </div>
        </div>
        {isPending ? <SkeletonRows rows={5} />
          : error ? <ErrorState error={error} retry={() => refetch()} />
          : data.items.length === 0 ? (
            <EmptyState title={active ? "No findings match these filters" : "No findings"} icon={<CheckCircle2 size={22} />}>
              {active ? "Try clearing a filter." : "All scanners came back clean for this commit."}
            </EmptyState>
          ) : (
            <div className={cx("transition-opacity", isFetching && "opacity-60")}>
              <DataTable<Finding>
                caption="Findings for this scan"
                rows={data.items}
                rowKey={(f) => f.id}
                onRowClick={(f) => onOpen(f.id)}
                page={{ page: filters.page, pageSize: data.page_size, total: data.total,
                        onPage: (page) => setFilters({ ...filters, page }) }}
                columns={[
                  { header: "Severity", cell: (f) => <SeverityBadge severity={f.severity} /> },
                  { header: "Finding", cell: (f) => (
                    <div className="min-w-0">
                      <p className="truncate font-medium" title={f.rule_id}>{f.package ? `${f.package} ${f.advisory_id}` : ruleName(f.rule_id)}</p>
                      <p className="line-clamp-1 max-w-md text-xs text-muted">{f.message_redacted}</p>
                    </div>
                  ) },
                  { header: "Location", hideBelow: "md", cell: (f) => <Mono className="text-xs">{location(f)}</Mono> },
                  { header: "Tool", hideBelow: "lg", cell: (f) => <span className="text-muted">{f.source_tool}</span> },
                  { header: "Status", hideBelow: "sm", cell: (f) => (
                    <span className={cx("text-xs", f.status === "excepted" ? "text-accent-ink" : "text-muted")}>{f.status}</span>
                  ) },
                ]}
              />
            </div>
          )}
      </Card>
    </div>
  );
}

export function ScanDetail() {
  const id = Number(useParams().id);
  const { data: scan, isPending, error, refetch } = useScan(id);
  const [params, setParams] = useSearchParams();
  const [filters, setFilters] = useState<FindingFilters>(EMPTY_FILTERS);
  const findingsRef = useRef<HTMLDivElement>(null);
  const toast = useToast();
  const openFinding = params.get("finding") ? Number(params.get("finding")) : null;

  const setFinding = (findingId: number | null) => {
    const next = new URLSearchParams(params);
    if (findingId === null) next.delete("finding");
    else next.set("finding", String(findingId));
    setParams(next, { replace: true });
  };

  const exportAs = (format: "pdf" | "csv" | "json") =>
    download(`/api/scans/${id}/report?format=${format}`, `commitshield-scan-${id}.${format}`)
      .then(() => toast(`${format.toUpperCase()} report downloaded`))
      .catch((err: Error) => toast(err.message, "error"));

  if (isPending) {
    return (
      <div className="space-y-6" role="status" aria-label="Loading scan">
        <Skeleton className="h-10 w-80" />
        <div className="grid gap-6 *:min-w-0 lg:grid-cols-3"><Skeleton className="h-64 lg:col-span-2" /><Skeleton className="h-64" /></div>
        <Skeleton className="h-96" />
      </div>
    );
  }
  if (error) return <><PageHeader title={`Scan #${id}`} /><ErrorState error={error} retry={() => refetch()} /></>;

  const d = scan.decision;
  const statuses = Object.fromEntries((d?.scanner_statuses ?? []).map((s) => [s.tool, s.status]));

  return (
    <>
      <PageHeader
        title={<>Scan #{scan.id} <span className="text-muted">·</span> <Link to={`/repositories/${scan.repository_id}`} className="hover:underline">{scan.repository}</Link></>}
        subtitle={
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            {scan.pr_number ? <>PR #{scan.pr_number}: {scan.branch} → {scan.base_branch}</> : <>{scan.scan_type} on {scan.branch}</>}
            <span>·</span><Mono title={scan.commit_sha}>{shortSha(scan.commit_sha)}</Mono>
            <span>·</span><time dateTime={scan.started_at} title={dateTime(scan.started_at)}>{timeAgo(scan.started_at)}</time>
            {scan.status === "superseded" && <span className="text-warn-ink">· superseded by a later re-run</span>}
          </span>
        }
        action={
          <div className="no-print flex flex-wrap gap-2">
            <Button variant="primary" onClick={() => exportAs("pdf")} icon={<FileText size={16} />}>Download PDF</Button>
            <Button onClick={() => exportAs("csv")} icon={<Download size={16} />}>CSV</Button>
            <Button onClick={() => exportAs("json")} icon={<Download size={16} />}>JSON</Button>
          </div>
        }
      />

      <motion.div variants={staggerParent} initial="initial" animate="animate" className="space-y-6">
        <div className="grid gap-6 *:min-w-0 lg:grid-cols-3">
          <Card title="Pipeline" className="lg:col-span-2">
            <Pipeline scanners={statuses} decision={d?.decision ?? null} />
          </Card>
          <Card className="flex flex-col items-center justify-center text-center">
            {d ? (
              <>
                <DecisionBadge outcome={d.decision} size={112} />
                <p className="mt-3 text-sm text-muted">Risk score <span className="font-semibold text-ink">{d.risk_score}</span></p>
                <dl className="mt-4 grid grid-cols-3 gap-2 text-center text-xs">
                  {(["critical", "high", "medium"] as const).map((s) => (
                    <div key={s} className="rounded-lg bg-raised px-3 py-2">
                      <dt className="capitalize text-muted">{s}</dt>
                      <dd className="text-lg font-semibold tabular-nums">{d.counts_by_severity[s] ?? 0}</dd>
                    </div>
                  ))}
                </dl>
              </>
            ) : <EmptyState title="No decision yet" />}
          </Card>
        </div>

        {d && (
          <div className="grid gap-6 *:min-w-0 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <WhyPanel scan={scan} onShow={(f) => {
                setFilters({ ...EMPTY_FILTERS, ...f });
                findingsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
              }} />
            </div>
            <Card title="Scanners & commit">
              <ul className="space-y-3 text-sm">
                {TOOLS.map((tool) => {
                  const status = d.scanner_statuses.find((s) => s.tool === tool);
                  const ok = status?.status === "ok";
                  return (
                    <li key={tool} className="flex items-start justify-between gap-3">
                      <div>
                        <p className="font-medium">{tool}</p>
                        <p className="text-xs text-muted">version <Mono className="text-xs">{scan.tool_versions[tool]?.version ?? "-"}</Mono>
                          {status?.exit_code !== undefined && status?.exit_code !== null && <> · exit {status.exit_code}</>}</p>
                        {status?.detail && <p className="mt-1 text-xs text-block-ink">{status.detail}</p>}
                      </div>
                      <span className={cx("rounded-full px-2 py-0.5 text-xs font-medium", ok ? "bg-pass/15 text-pass-ink" : "bg-block/15 text-block-ink")}>
                        {status?.status ?? "missing"}
                      </span>
                    </li>
                  );
                })}
              </ul>
              <div className="mt-5 border-t border-line pt-4 text-xs text-muted">
                <p>Commit</p>
                <Mono className="break-all text-xs">{scan.commit_sha}</Mono>
                <p className="mt-2">Evaluated {dateTime(d.evaluated_at)}</p>
              </div>
            </Card>
          </div>
        )}

        <FindingsCard scanId={id} filters={filters} setFilters={setFilters} onOpen={setFinding} anchor={findingsRef} />
        <RawOutput scanId={id} />
      </motion.div>

      <FindingDrawer findingId={openFinding} onClose={() => setFinding(null)} />
    </>
  );
}
