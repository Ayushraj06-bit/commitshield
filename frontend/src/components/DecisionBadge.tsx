import { motion, useReducedMotion } from "framer-motion";
import type { Outcome } from "../lib/types";

const SHIELD = "M32 4 8 13v16.5C8 44.6 18.2 56.4 32 60c13.8-3.6 24-15.4 24-30.5V13L32 4Z";
const COLOR: Record<Outcome, string> = { PASS: "var(--pass)", WARN: "var(--warn)", BLOCK: "var(--block)" };
const glow = (color: string, percent: number) => `color-mix(in srgb, ${color} ${percent}%, transparent)`;
// Text uses the theme's AA-contrast inks; the shield graphic keeps the bright status colour (3:1 is enough there).
const INK: Record<Outcome, string> = { PASS: "text-pass-ink", WARN: "text-warn-ink", BLOCK: "text-block-ink" };
const LABEL: Record<Outcome, string> = { PASS: "Passed", WARN: "Passed with warnings", BLOCK: "Blocked" };

/**
 * Animated shield for a decision.
 * PASS: outline draws in, then a checkmark. WARN: soft amber pulse. BLOCK: one small shake + red glow.
 * With reduced motion the final state is shown immediately.
 */
export function DecisionBadge({ outcome, size = 96, showLabel = true }:
  { outcome: Outcome; size?: number; showLabel?: boolean }) {
  const reduced = useReducedMotion();
  const color = COLOR[outcome];
  const start = reduced ? false : { pathLength: 0 }; // draw-in from nothing, unless motion is reduced

  return (
    <div className="inline-flex flex-col items-center gap-2" role="img" aria-label={`Decision: ${outcome} (${LABEL[outcome]})`}>
      <motion.svg
        key={outcome}
        width={size}
        height={size}
        viewBox="0 0 64 64"
        initial={false}
        animate={
          reduced ? undefined
            : outcome === "BLOCK" ? { x: [0, -4, 4, -3, 3, 0] }
            : outcome === "WARN" ? { scale: [1, 1.05, 1] }
            : undefined
        }
        transition={
          outcome === "WARN"
            ? { duration: 2.2, repeat: Infinity, ease: "easeInOut" }
            : { duration: 0.4, delay: 0.25, ease: "easeInOut" }
        }
        style={{ filter: outcome === "BLOCK" ? `drop-shadow(0 0 14px ${glow(color, 53)})` : `drop-shadow(0 0 8px ${glow(color, 27)})` }}
      >
        <motion.path d={SHIELD} fill={color} fillOpacity={0.12} initial={{ opacity: 0 }} animate={{ opacity: 1 }}
                     transition={{ duration: 0.3 }} />
        <motion.path d={SHIELD} fill="none" stroke={color} strokeWidth={3} strokeLinejoin="round"
                     initial={start} animate={{ pathLength: 1 }} transition={{ duration: 0.4, ease: "easeInOut" }} />
        {outcome === "PASS" && (
          <motion.path d="M22 33l7 7 14-15" fill="none" stroke={color} strokeWidth={4} strokeLinecap="round"
                       strokeLinejoin="round" initial={start} animate={{ pathLength: 1 }}
                       transition={{ duration: 0.3, delay: reduced ? 0 : 0.35, ease: "easeOut" }} />
        )}
        {outcome === "WARN" && (
          <g stroke={color} strokeWidth={4} strokeLinecap="round">
            <line x1="32" y1="21" x2="32" y2="35" />
            <line x1="32" y1="43" x2="32" y2="43.5" />
          </g>
        )}
        {outcome === "BLOCK" && (
          <g stroke={color} strokeWidth={4} strokeLinecap="round">
            <line x1="24" y1="24" x2="40" y2="40" />
            <line x1="40" y1="24" x2="24" y2="40" />
          </g>
        )}
      </motion.svg>
      {showLabel && (
        <span className={`text-lg font-semibold tracking-wide ${INK[outcome]}`}>
          {outcome}
        </span>
      )}
    </div>
  );
}
