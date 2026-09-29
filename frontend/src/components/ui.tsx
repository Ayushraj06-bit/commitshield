import { animate, motion, useInView, useReducedMotion } from "framer-motion";
import { AlertTriangle, Inbox, RefreshCw } from "lucide-react";
import { type ButtonHTMLAttributes, type ReactNode, useEffect, useId, useRef, useState } from "react";
import { staggerItem } from "../lib/motion";
import type { Outcome, Severity } from "../lib/types";

export const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");

// --- Button -------------------------------------------------------------------

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "success";

const BUTTON: Record<ButtonVariant, string> = {
  primary: "bg-indigo-600 text-white hover:bg-indigo-500 shadow-[0_8px_24px_-12px_rgb(99_102_241/0.8)]",
  secondary: "bg-surface text-ink border border-line hover:bg-raised",
  ghost: "text-muted hover:text-ink hover:bg-raised",
  danger: "bg-block/10 text-block-ink border border-block/30 hover:bg-block/20",
  success: "bg-pass/10 text-pass-ink border border-pass/30 hover:bg-pass/20",
};

export function Button({ variant = "secondary", className, icon, children, ...props }:
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; icon?: ReactNode }) {
  return (
    <button
      type="button"
      {...props}
      className={cx(
        "inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition",
        "disabled:cursor-not-allowed disabled:opacity-50", BUTTON[variant], className,
      )}
    >
      {icon}
      {children}
    </button>
  );
}

// --- Card ---------------------------------------------------------------------

export function Card({ title, action, className, children, hover = false }:
  { title?: ReactNode; action?: ReactNode; className?: string; children: ReactNode; hover?: boolean }) {
  return (
    <motion.section
      variants={staggerItem}
      whileHover={hover ? { y: -2 } : undefined}
      transition={{ duration: 0.18 }}
      className={cx("rounded-[var(--radius-card)] border border-line bg-surface p-5 shadow-[var(--shadow-soft)]", className)}
    >
      {(title || action) && (
        <header className="mb-4 flex items-center justify-between gap-3">
          {title && <h2 className="text-sm font-semibold text-ink">{title}</h2>}
          {action}
        </header>
      )}
      {children}
    </motion.section>
  );
}

// --- Count-up number & StatCard ---------------------------------------------------------

export function CountUp({ value, format = (n) => Math.round(n).toLocaleString() }:
  { value: number; format?: (n: number) => string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const inView = useInView(ref, { once: true });
  const reduced = useReducedMotion();
  const [shown, setShown] = useState(reduced ? value : 0);
  useEffect(() => {
    if (!inView) return;
    if (reduced) return setShown(value);
    const controls = animate(0, value, { duration: 0.8, ease: [0.22, 1, 0.36, 1], onUpdate: setShown });
    return () => controls.stop();
  }, [inView, value, reduced]);
  return <span ref={ref} aria-label={format(value)}>{format(shown)}</span>;
}

export function StatCard({ label, value, icon, tone = "default", hint, format }:
  { label: string; value: number; icon: ReactNode; tone?: "default" | "block" | "pass" | "warn"; hint?: string;
    format?: (n: number) => string }) {
  const toneClass = { default: "text-accent-ink bg-accent/10", block: "text-block-ink bg-block/10",
                      pass: "text-pass-ink bg-pass/10", warn: "text-warn-ink bg-warn/10" }[tone];
  return (
    <Card hover>
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-sm text-muted">{label}</p>
          <p className="mt-2 text-3xl font-semibold tracking-tight tabular-nums">
            <CountUp value={value} format={format} />
          </p>
          {hint && <p className="mt-1 text-xs text-muted">{hint}</p>}
        </div>
        <span className={cx("grid size-10 place-items-center rounded-xl", toneClass)} aria-hidden>{icon}</span>
      </div>
    </Card>
  );
}

// --- Badges -------------------------------------------------------------------

const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "bg-block/15 text-block-ink border-block/30",
  high: "bg-orange-500/15 text-orange-800 dark:text-orange-300 border-orange-500/30",
  medium: "bg-warn/15 text-warn-ink border-warn/30",
  low: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
  info: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
  unknown: "bg-slate-500/10 text-muted border-line",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={cx("inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium capitalize",
                        SEVERITY_STYLE[severity])}>
      {severity}
    </span>
  );
}

const OUTCOME_STYLE: Record<Outcome, string> = {
  PASS: "bg-pass/15 text-pass-ink border-pass/30",
  WARN: "bg-warn/15 text-warn-ink border-warn/30",
  BLOCK: "bg-block/15 text-block-ink border-block/30",
};

/** Compact decision label for tables and lists (the animated shield is DecisionBadge). */
export function OutcomePill({ outcome }: { outcome: Outcome | null | undefined }) {
  if (!outcome) return <span className="text-xs text-muted">no decision</span>;
  return (
    <span className={cx("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold",
                        OUTCOME_STYLE[outcome])}>
      <span className={cx("size-1.5 rounded-full", { PASS: "bg-pass", WARN: "bg-warn", BLOCK: "bg-block" }[outcome])}
            aria-hidden />
      {outcome}
    </span>
  );
}

export function Mono({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return <code title={title} className={cx("font-mono text-[0.8125rem] text-ink", className)}>{children}</code>;
}

// --- FilterChips ------------------------------------------------------------------

export function FilterChips<T extends string>({ label, options, selected, onChange, multiple = true, render }:
  { label: string; options: readonly T[]; selected: T[]; onChange: (next: T[]) => void; multiple?: boolean;
    render?: (option: T) => ReactNode }) {
  const toggle = (option: T) => {
    const on = selected.includes(option);
    onChange(multiple ? (on ? selected.filter((o) => o !== option) : [...selected, option]) : on ? [] : [option]);
  };
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-2">
      <span className="text-xs font-medium text-muted">{label}</span>
      {options.map((option) => {
        const on = selected.includes(option);
        return (
          <motion.button
            key={option}
            type="button"
            aria-pressed={on}
            onClick={() => toggle(option)}
            whileTap={{ scale: 0.96 }}
            className={cx("rounded-full border px-3 py-1 text-xs font-medium capitalize transition-colors",
                          on ? "border-accent bg-accent/15 text-accent-ink" : "border-line text-muted hover:text-ink")}
          >
            {render ? render(option) : option.replace(/_/g, " ")}
          </motion.button>
        );
      })}
    </div>
  );
}

// --- Tabs (animated underline) ------------------------------------------------------

export function Tabs<T extends string>({ tabs, value, onChange, label }:
  { tabs: { id: T; label: ReactNode }[]; value: T; onChange: (id: T) => void; label: string }) {
  const group = useId();
  return (
    <div role="tablist" aria-label={label} className="flex gap-1 overflow-x-auto border-b border-line">
      {tabs.map((tab) => {
        const active = tab.id === value;
        return (
          <button
            key={tab.id}
            role="tab"
            type="button"
            aria-selected={active}
            onClick={() => onChange(tab.id)}
            className={cx("relative whitespace-nowrap px-3 py-2.5 text-sm font-medium transition-colors",
                          active ? "text-ink" : "text-muted hover:text-ink")}
          >
            {tab.label}
            {active && (
              <motion.span layoutId={`tab-${group}`} className="bg-gradient-accent absolute inset-x-2 -bottom-px h-0.5 rounded-full"
                           transition={{ type: "spring", stiffness: 500, damping: 40 }} />
            )}
          </button>
        );
      })}
    </div>
  );
}

// --- States -------------------------------------------------------------------

export function EmptyState({ title, children, icon, action }:
  { title: string; children?: ReactNode; icon?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 px-6 py-12 text-center">
      <span className="grid size-12 place-items-center rounded-2xl bg-raised text-muted" aria-hidden>
        {icon ?? <Inbox size={22} />}
      </span>
      <p className="font-medium text-ink">{title}</p>
      {children && <p className="max-w-md text-sm text-muted">{children}</p>}
      {action}
    </div>
  );
}

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  const message = error instanceof Error ? error.message : "Something went wrong";
  return (
    <div role="alert" className="flex flex-col items-center gap-3 rounded-[var(--radius-card)] border border-block/30 bg-block/5 px-6 py-10 text-center">
      <AlertTriangle className="text-block-ink" size={24} aria-hidden />
      <p className="font-medium">Couldn't load this</p>
      <p className="max-w-md text-sm text-muted">{message}</p>
      {retry && <Button onClick={retry} icon={<RefreshCw size={14} />}>Try again</Button>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("shimmer rounded-lg", className)} aria-hidden />;
}

export function SkeletonRows({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-3" role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-10 w-full" />)}
    </div>
  );
}

// --- CodeSnippet ------------------------------------------------------------------

export function CodeSnippet({ start, lines, highlight, label }:
  { start: number; lines: string[]; highlight?: number | null; label: string }) {
  return (
    <figure className="overflow-hidden rounded-lg border border-line bg-canvas">
      <figcaption className="border-b border-line px-3 py-1.5 font-mono text-xs text-muted">{label}</figcaption>
      <pre className="overflow-x-auto py-2 text-[0.8125rem] leading-6" tabIndex={0}>
        <code className="font-mono">
          {lines.map((line, i) => {
            const n = start + i;
            const hot = n === highlight;
            return (
              <span key={n} className={cx("flex", hot && "bg-block/10")}>
                <span className="w-12 shrink-0 select-none pr-3 text-right text-muted" aria-hidden>{n}</span>
                <span className={cx("whitespace-pre pr-4", hot && "text-ink")}>{line || " "}</span>
              </span>
            );
          })}
        </code>
      </pre>
    </figure>
  );
}

// --- Layout helpers -----------------------------------------------------------------

export function PageHeader({ title, subtitle, action }: { title: ReactNode; subtitle?: ReactNode; action?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <div className="mt-1 text-sm text-muted">{subtitle}</div>}
      </div>
      {action}
    </div>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block space-y-1.5">
      <span className="text-sm font-medium">{label}</span>
      {children}
      {hint && <span className="block text-xs text-muted">{hint}</span>}
    </label>
  );
}

export const inputClass =
  "w-full rounded-lg border border-line bg-canvas px-3 py-2 text-sm text-ink placeholder:text-muted/70 focus:border-accent";
