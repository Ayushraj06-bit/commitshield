import { ChevronDown, Copy, Download, Terminal } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { saveBlob } from "../lib/api";
import { formatOutput, jsonTokens, type TokenKind } from "../lib/output";
import { useRawOutput } from "../lib/queries";
import type { RawScannerOutput } from "../lib/types";
import { useToast } from "./Toast";
import { Button, Card, EmptyState, ErrorState, Mono, SkeletonRows, Tabs, cx } from "./ui";

const PREVIEW_CHARS = 100_000; // shown until "Show full output"
const HIGHLIGHT_CHARS = 200_000; // bigger than this renders unhighlighted: tens of thousands of spans stall the page
const TOKEN_CLASS: Record<TokenKind, string> = {
  key: "text-code-key", string: "text-code-string", number: "text-code-number", literal: "text-code-literal",
};

/** One stream (stdout or stderr). Copy and Download give the text exactly as stored, not the pretty-printed view. */
function OutputBlock({ label, raw, filename, empty }: { label: string; raw: string | null; filename: string; empty: string }) {
  const toast = useToast();
  const [full, setFull] = useState(false);
  const { kind, text } = useMemo(() => formatOutput(raw), [raw]);
  const newline = text.lastIndexOf("\n", PREVIEW_CHARS);
  const cut = full || text.length <= PREVIEW_CHARS ? text.length : newline > 0 ? newline : PREVIEW_CHARS;
  const shown = text.slice(0, cut);
  const body = useMemo(() => kind === "json" && shown.length <= HIGHLIGHT_CHARS
    ? jsonTokens(shown).map((t, i) => t.kind ? <span key={i} className={TOKEN_CLASS[t.kind]}>{t.text}</span> : t.text)
    : shown, [kind, shown]);

  const copy = () => Promise.resolve()
    .then(() => navigator.clipboard.writeText(raw ?? ""))
    .then(() => toast(`${label} copied`))
    .catch(() => toast("Couldn't copy: the browser blocked clipboard access", "error"));
  const json = kind === "json";
  const save = () => saveBlob(new Blob([raw ?? ""], { type: json ? "application/json" : "text/plain" }),
                              `${filename}.${json ? "json" : "txt"}`);

  return (
    <section aria-label={label}>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-mono text-xs font-semibold text-muted">{label}{json && <span className="font-sans font-normal"> · JSON</span>}</h3>
        {kind !== "empty" && (
          <div className="flex gap-1">
            <Button variant="ghost" className="px-2.5 py-1 text-xs" onClick={copy} aria-label={`Copy ${label}`}
                    icon={<Copy size={14} aria-hidden />}>Copy</Button>
            <Button variant="ghost" className="px-2.5 py-1 text-xs" onClick={save} aria-label={`Download ${label}`}
                    icon={<Download size={14} aria-hidden />}>Download</Button>
          </div>
        )}
      </div>
      {kind === "empty" ? (
        <p className="rounded-lg border border-dashed border-line px-3 py-3 text-sm text-muted">{empty}</p>
      ) : (
        <>
          <pre tabIndex={0} aria-label={`${label} output`}
               className="max-h-[28rem] overflow-auto rounded-lg border border-line bg-canvas p-3 font-mono text-[0.8125rem] leading-5 text-ink">
            <code>{body}</code>
          </pre>
          {cut < text.length && (
            <p className="mt-2 flex flex-wrap items-center gap-x-2 text-xs text-muted">
              Showing the first {cut.toLocaleString()} of {text.length.toLocaleString()} characters.
              <button type="button" onClick={() => setFull(true)} className="font-medium text-accent-ink hover:underline">
                Show full output
              </button>
            </p>
          )}
        </>
      )}
    </section>
  );
}

function ScannerOutput({ scanId, out }: { scanId: number; out: RawScannerOutput }) {
  const ok = out.status === "ok";
  const file = `commitshield-scan-${scanId}-${out.tool}`;
  return (
    <div className="space-y-4 pt-4">
      <p className="flex flex-wrap items-center gap-3 text-sm">
        <span className={cx("rounded-full px-2 py-0.5 text-xs font-medium", ok ? "bg-pass/15 text-pass-ink" : "bg-block/15 text-block-ink")}>
          {out.status}
        </span>
        <span className="text-muted">exit code <Mono className="text-xs">{out.exit_code ?? "none"}</Mono></span>
      </p>
      <OutputBlock label="stdout" raw={out.stdout} filename={`${file}-stdout`}
                   empty={ok ? "The scanner printed nothing to stdout." : "No stdout was kept for this run."} />
      <OutputBlock label="stderr" raw={out.stderr} filename={`${file}-stderr`} empty="Nothing on stderr." />
    </div>
  );
}

/** Collapsed by default; the output is only fetched when opened. */
export function RawOutput({ scanId }: { scanId: number }) {
  const [open, setOpen] = useState(false);
  const [tool, setTool] = useState<string | null>(null);
  const { data, isPending, error, refetch } = useRawOutput(scanId, open);
  const panel = useId();
  const current = data?.find((o) => o.tool === tool) ?? data?.[0];

  return (
    <Card>
      <h2>
        <button type="button" aria-expanded={open} aria-controls={panel} onClick={() => setOpen(!open)}
                className="flex w-full items-center justify-between gap-3 text-left text-sm font-semibold text-ink">
          <span className="flex items-center gap-2"><Terminal size={16} className="text-muted" aria-hidden /> Raw scanner output</span>
          <ChevronDown size={16} className={cx("text-muted transition-transform", open && "rotate-180")} aria-hidden />
        </button>
      </h2>
      {open && (
        <div id={panel} className="mt-4">
          <p className="mb-3 text-xs text-muted">
            What each scanner printed, as CI uploaded it. The findings above are parsed from this. Secret-looking values
            are masked here too.
          </p>
          {isPending ? <SkeletonRows rows={3} />
            : error ? <ErrorState error={error} retry={() => refetch()} />
            : !current ? (
              <EmptyState title="No raw output for this scan">
                It was uploaded before CommitShield started keeping scanner output.
              </EmptyState>
            ) : (
              <>
                <Tabs label="Scanner" value={current.tool} onChange={setTool}
                      tabs={data.map((o) => ({ id: o.tool, label: o.status === "ok" ? o.tool : `${o.tool} (${o.status})` }))} />
                <ScannerOutput key={current.tool} scanId={scanId} out={current} />
              </>
            )}
        </div>
      )}
    </Card>
  );
}
