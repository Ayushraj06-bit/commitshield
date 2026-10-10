import { useReducedMotion } from "framer-motion";
import { Area, AreaChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { DashboardSummary, Outcome } from "../lib/types";

// Severity palette (theme tokens in index.css): distinct in hue AND lightness, legible on both themes.
const SERIES = [
  { key: "critical", color: "var(--block)" },
  { key: "high", color: "var(--sev-high)" },
  { key: "medium", color: "var(--warn)" },
  { key: "low", color: "var(--sev-low)" },
] as const;

const tooltipStyle = {
  background: "var(--surface)",
  border: "1px solid var(--line)",
  borderRadius: 10,
  color: "var(--ink)",
  fontSize: 12,
};

/** 30-day stacked area of findings by severity. Animates in once; static with reduced motion. */
export function SeverityTrend({ data }: { data: DashboardSummary["severity_trend"] }) {
  const reduced = useReducedMotion();
  const rows = data.map((d) => ({ date: d.date.slice(5), ...d.counts }));
  const total = rows.reduce((sum, r) => sum + SERIES.reduce((s, x) => s + (r[x.key] ?? 0), 0), 0);
  return (
    <div>
      <div className="h-64" role="img" aria-label={`Findings by severity over 30 days, ${total} in total`}>
        <ResponsiveContainer>
          <AreaChart data={rows} margin={{ left: -18, right: 8, top: 8 }}>
            <defs>
              {SERIES.map((s) => (
                <linearGradient key={s.key} id={`fill-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={s.color} stopOpacity={0.45} />
                  <stop offset="100%" stopColor={s.color} stopOpacity={0.02} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid stroke="var(--line)" strokeDasharray="3 4" vertical={false} />
            <XAxis dataKey="date" tick={{ fill: "var(--muted)", fontSize: 11 }} tickLine={false} axisLine={false}
                   interval="preserveStartEnd" minTickGap={28} />
            <YAxis allowDecimals={false} tick={{ fill: "var(--muted)", fontSize: 11 }} tickLine={false} axisLine={false} />
            <Tooltip contentStyle={tooltipStyle} cursor={{ stroke: "var(--line)" }} />
            {SERIES.map((s) => (
              <Area key={s.key} type="monotone" dataKey={s.key} stackId="1" stroke={s.color} strokeWidth={1.6}
                    fill={`url(#fill-${s.key})`} isAnimationActive={!reduced} animationDuration={700} />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <ul className="mt-3 flex flex-wrap gap-4 text-xs text-muted">
        {SERIES.map((s) => (
          <li key={s.key} className="flex items-center gap-1.5 capitalize">
            <span className="size-2.5 rounded-sm" style={{ background: s.color }} aria-hidden />
            {s.key}
          </li>
        ))}
      </ul>
    </div>
  );
}

const OUTCOME_COLOR: Record<Outcome, string> = { PASS: "var(--pass)", WARN: "var(--warn)", BLOCK: "var(--block)" };

/** PASS/WARN/BLOCK split for the last 30 days, with the pass rate in the middle. */
export function DecisionDonut({ outcomes, passRate }: { outcomes: Record<Outcome, number>; passRate: number }) {
  const reduced = useReducedMotion();
  const data = (Object.keys(OUTCOME_COLOR) as Outcome[]).map((o) => ({ name: o, value: outcomes[o] ?? 0 }));
  const total = data.reduce((s, d) => s + d.value, 0);
  return (
    <div className="flex flex-col items-center gap-4 sm:flex-row sm:justify-around">
      <div className="relative size-44" role="img"
           aria-label={`Decisions in 30 days: ${data.map((d) => `${d.value} ${d.name}`).join(", ")}`}>
        <ResponsiveContainer>
          <PieChart>
            <Pie data={total ? data : [{ name: "none", value: 1 }]} dataKey="value" innerRadius="68%" outerRadius="100%"
                 paddingAngle={total ? 2 : 0} stroke="none" isAnimationActive={!reduced} animationDuration={700}>
              {(total ? data : [{ name: "none" }]).map((d) => (
                <Cell key={d.name} fill={OUTCOME_COLOR[d.name as Outcome] ?? "var(--line)"} />
              ))}
            </Pie>
            {total > 0 && <Tooltip contentStyle={tooltipStyle} />}
          </PieChart>
        </ResponsiveContainer>
        <div className="absolute inset-0 grid place-items-center text-center">
          <div>
            <p className="text-2xl font-semibold tabular-nums">{Math.round(passRate * 100)}%</p>
            <p className="text-xs text-muted">pass rate</p>
          </div>
        </div>
      </div>
      <ul className="space-y-2 text-sm">
        {data.map((d) => (
          <li key={d.name} className="flex items-center gap-3">
            <span className="size-2.5 rounded-full" style={{ background: OUTCOME_COLOR[d.name] }} aria-hidden />
            <span className="w-14 text-muted">{d.name}</span>
            <span className="font-medium tabular-nums">{d.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
