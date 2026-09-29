// Shared motion: transform/opacity only, 150-400ms. <MotionConfig reducedMotion="user"> (main.tsx) drops
// transform animations for users who prefer reduced motion; SVG draw/pulse/count-up check useReducedMotion().
import type { Transition, Variants } from "framer-motion";

export const EASE = [0.22, 1, 0.36, 1] as const;
export const fast: Transition = { duration: 0.18, ease: EASE };
export const base: Transition = { duration: 0.3, ease: EASE };

export const pageVariants: Variants = {
  initial: { opacity: 0, y: 8 },
  animate: { opacity: 1, y: 0, transition: base },
  exit: { opacity: 0, y: -8, transition: fast },
};

export const staggerParent: Variants = {
  initial: {},
  animate: { transition: { staggerChildren: 0.05, delayChildren: 0.04 } },
};

export const staggerItem: Variants = {
  initial: { opacity: 0, y: 8 },
  animate: { opacity: 1, y: 0, transition: base },
};

