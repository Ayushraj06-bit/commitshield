import { useReducedMotion } from "framer-motion";
import { useEffect, useState } from "react";
import type { Outcome, ScannerState } from "../lib/types";
import { DecisionBadge } from "./DecisionBadge";

type NodeState = "queued" | "running" | "done" | "failed";

const STROKE: Record<NodeState, string> = { queued: "var(--line)", running: "var(--cyan)", done: "var(--pass)", failed: "var(--block)" };
const glow = (color: string, percent: number) => `color-mix(in srgb, ${color} ${percent}%, transparent)`;
const TOOLS = [
  { id: "semgrep", label: "Semgrep", sub: "SAST", y: 20 },
  { id: "gitleaks", label: "Gitleaks", sub: "Secrets", y: 95 },
  { id: "osv-scanner", label: "OSV-Scanner", sub: "Dependencies", y: 170 },
] as const;
const MID = 120; // vertical centre line
const STAGES = 5; // 0 queued … 5 decision revealed

function Node({ x, y, w, label, sub, state }:
  { x: number; y: number; w: number; label: string; sub?: string; state: NodeState }) {
  return (
    <g>
      {/* A CSS transition, not Framer Motion: Motion would freeze var() to one theme's colour. */}
      <rect
        x={x} y={y} width={w} height={50} rx={12}
        fill="var(--surface)"
        stroke={STROKE[state]}
        strokeWidth={state === "queued" ? 1.5 : 2}
        style={{ transition: "stroke 0.3s",
                 filter: state === "running" ? `drop-shadow(0 0 8px ${glow("var(--cyan)", 55)})`
                       : state === "done" ? `drop-shadow(0 0 6px ${glow("var(--pass)", 25)})` : undefined }}
      />
      <text x={x + w / 2} y={y + (sub ? 22 : 30)} textAnchor="middle" fontSize="13" fontWeight="600" fill="var(--ink)">
        {label}
      </text>
      {sub && (
        <text x={x + w / 2} y={y + 38} textAnchor="middle" fontSize="10.5" fill="var(--muted)">
          {state === "failed" ? "failed" : sub}
        </text>
      )}
    </g>
  );
}

function Connector({ d, active, done, failed }: { d: string; active: boolean; done: boolean; failed?: boolean }) {
  const reduced = useReducedMotion();
  const color = failed ? "var(--block)" : done ? "var(--pass)" : active ? "var(--cyan)" : "var(--line)";
  return (
    <g>
      <path d={d} fill="none" stroke={color} strokeWidth={1.75} strokeDasharray={done || active ? undefined : "4 5"} />
      {active && !reduced && (
        <circle r={3.2} fill="var(--cyan)">
          <animateMotion dur="1.1s" repeatCount="indefinite" path={d} />
        </circle>
      )}
    </g>
  );
}

const curve = (x1: number, y1: number, x2: number, y2: number) => {
  const mx = (x1 + x2) / 2;
  return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`;
};

/**
 * The CommitShield pipeline: PR → [Semgrep | Gitleaks | OSV] → Normalize → Policy → Decision.
 * On mount it replays the run stage by stage (instant with reduced motion); `decision` null = still deciding.
 */
export function Pipeline({ scanners, decision, replay = true }:
  { scanners: Record<string, ScannerState | undefined>; decision: Outcome | null; replay?: boolean }) {
  const reduced = useReducedMotion();
  const final = decision ? STAGES : 3;
  const [stage, setStage] = useState(reduced || !replay ? final : 0);

  useEffect(() => {
    if (reduced || !replay) return setStage(final);
    setStage(0);
    const timer = setInterval(() => setStage((s) => (s >= final ? s : s + 1)), 520);
    return () => clearInterval(timer);
  }, [final, reduced, replay]);

  const scannerState = (tool: string): NodeState => {
    if (stage < 1) return "queued";
    if (stage === 1) return "running";
    return scanners[tool] === "ok" ? "done" : "failed";
  };
  const later = (at: number): NodeState => (stage > at ? "done" : stage === at ? "running" : "queued");
  const normalize = later(2);
  const policy = decision ? later(3) : stage >= 3 ? "running" : "queued";
  const revealed = decision && stage >= STAGES;

  return (
    <figure className="w-full">
      <svg viewBox="0 0 800 240" className="h-auto w-full" role="img"
           aria-label={`Pipeline: scanners ${TOOLS.map((t) => `${t.label} ${scanners[t.id] ?? "missing"}`).join(", ")}; decision ${decision ?? "pending"}`}>
        <Node x={10} y={MID - 25} w={96} label="Pull request" state={stage >= 1 ? "done" : "running"} />
        {TOOLS.map((t) => {
          const state = scannerState(t.id);
          return (
            <g key={t.id}>
              <Connector d={curve(106, MID, 170, t.y + 25)} active={stage === 1} done={stage >= 2} />
              <Node x={170} y={t.y} w={134} label={t.label} sub={t.sub} state={state} />
              <Connector d={curve(304, t.y + 25, 360, MID)} active={stage === 2} done={stage >= 3}
                         failed={state === "failed"} />
            </g>
          );
        })}
        <Node x={360} y={MID - 25} w={118} label="Normalize" sub="dedup · redact" state={normalize} />
        <Connector d={`M478,${MID} L530,${MID}`} active={stage === 3} done={stage >= 4} />
        <Node x={530} y={MID - 25} w={112} label="Policy" sub="deterministic" state={policy} />
        <Connector d={`M642,${MID} L690,${MID}`} active={stage === 4} done={!!revealed} />
        <foreignObject x={688} y={52} width={112} height={140}>
          <div className="flex h-full items-center justify-center">
            {decision && revealed ? (
              <DecisionBadge outcome={decision} size={70} />
            ) : (
              <span className="rounded-xl border border-dashed border-line px-3 py-6 text-xs text-muted">
                {decision ? "deciding…" : "awaiting results"}
              </span>
            )}
          </div>
        </foreignObject>
      </svg>
      <ul className="sr-only">
        {TOOLS.map((t) => <li key={t.id}>{t.label}: {scanners[t.id] ?? "missing"}</li>)}
        <li>Decision: {decision ?? "pending"}</li>
      </ul>
    </figure>
  );
}
