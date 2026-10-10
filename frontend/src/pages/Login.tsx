import { motion, useReducedMotion } from "framer-motion";
import { KeyRound, PlayCircle } from "lucide-react";
import { type FormEvent, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { ThemeToggle } from "../components/AppShell";
import { Button, inputClass } from "../components/ui";
import { setDevToken } from "../lib/api";

function GitHubMark() {
  return (
    <svg viewBox="0 0 16 16" width="18" height="18" fill="currentColor" aria-hidden>
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
    </svg>
  );
}

const ERRORS: Record<string, string> = {
  oauth_not_configured:
    "GitHub sign-in isn't configured on this server yet: set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in .env (see docs/setup.md step 6). Meanwhile, use a session token below.",
};

/** Slow drifting grid + floating particles. Transform/opacity only; static with reduced motion. */
function HeroBackground() {
  const reduced = useReducedMotion();
  const particles = useMemo(
    () => Array.from({ length: 26 }, (_, i) => ({
      left: (i * 37) % 100, top: (i * 53) % 100, size: 2 + (i % 3), delay: (i % 7) * 0.9, duration: 7 + (i % 5) * 2,
    })),
    [],
  );
  return (
    <div className="pointer-events-none absolute inset-0 overflow-hidden" aria-hidden>
      <motion.div
        className="absolute -inset-[40px] opacity-60"
        style={{
          backgroundImage:
            "linear-gradient(color-mix(in srgb, var(--indigo) 12%, transparent) 1px, transparent 1px), linear-gradient(90deg, color-mix(in srgb, var(--indigo) 12%, transparent) 1px, transparent 1px)",
          backgroundSize: "40px 40px",
          maskImage: "radial-gradient(ellipse at center, black 30%, transparent 75%)",
        }}
        animate={reduced ? undefined : { x: [0, 40], y: [0, 40] }}
        transition={{ duration: 18, repeat: Infinity, ease: "linear" }}
      />
      <div className="absolute left-1/2 top-1/2 size-[36rem] -translate-x-1/2 -translate-y-1/2 rounded-full opacity-30 blur-3xl"
           style={{ background: "radial-gradient(circle, var(--indigo) 0%, var(--cyan) 45%, transparent 70%)" }} />
      {!reduced && particles.map((p, i) => (
        <motion.span
          key={i}
          className="absolute rounded-full bg-cyan"
          style={{ left: `${p.left}%`, top: `${p.top}%`, width: p.size, height: p.size }}
          animate={{ y: [0, -30, 0], opacity: [0, 0.8, 0] }}
          transition={{ duration: p.duration, delay: p.delay, repeat: Infinity, ease: "easeInOut" }}
        />
      ))}
    </div>
  );
}

export function Login() {
  const [params] = useSearchParams();
  const [token, setToken] = useState("");
  const reduced = useReducedMotion();
  const error = params.get("error");

  const submitToken = (e: FormEvent) => {
    e.preventDefault();
    setDevToken(token.trim());
    window.location.assign("/");
  };

  return (
    <main className="relative grid min-h-screen place-items-center bg-canvas px-4 text-ink">
      <HeroBackground />
      <ThemeToggle className="absolute right-4 top-4" />
      <motion.div
        initial={{ opacity: 0, y: 12 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
        className="relative w-full max-w-md rounded-2xl border border-line bg-surface/80 p-8 text-center shadow-2xl backdrop-blur"
      >
        <motion.img
          src="/shield.svg"
          alt=""
          className="mx-auto size-20"
          style={{ filter: "drop-shadow(0 0 24px color-mix(in srgb, var(--cyan) 55%, transparent))" }}
          animate={reduced ? undefined : { scale: [1, 1.04, 1] }}
          transition={{ duration: 3.2, repeat: Infinity, ease: "easeInOut" }}
        />
        <h1 className="mt-5 text-2xl font-semibold tracking-tight">
          Commit<span className="text-gradient">Shield</span>
        </h1>
        <p className="mt-2 text-sm text-muted">
          Risk-aware secure code integration. Every pull request scanned, judged by explainable policy, and gated
          before merge.
        </p>

        {error && (
          <p role="alert" className="mt-5 rounded-lg border border-warn/30 bg-warn/10 px-3 py-2 text-left text-sm text-warn-ink">
            {ERRORS[error] ?? "Sign-in failed. Please try again."}
          </p>
        )}

        <a href="/api/auth/github/login"
           className="mt-6 flex w-full items-center justify-center gap-2 rounded-lg bg-ink px-4 py-2.5 text-sm font-semibold text-surface transition hover:bg-ink/85 dark:bg-white dark:text-on-bright dark:hover:bg-slate-200">
          <GitHubMark /> Sign in with GitHub
        </a>
        <p className="mt-3 text-xs text-muted">Only your public GitHub profile is requested. New accounts start as developer.</p>

        <div className="mt-6 border-t border-line pt-5 text-left">
          <a href="/?mock" className="flex items-center justify-center gap-2 text-sm text-accent-ink hover:underline">
            <PlayCircle size={16} aria-hidden /> Explore with mock data (no backend needed)
          </a>
          {import.meta.env.DEV && (
            <details className="mt-4 text-sm" open={error === "oauth_not_configured"}>
              <summary className="cursor-pointer text-muted">Developer sign-in with a session token</summary>
              <form onSubmit={submitToken} className="mt-3 space-y-2">
                <label className="block text-xs text-muted" htmlFor="token">
                  Paste the output of <code className="font-mono">docker compose exec backend python -m app.cli session &lt;github_user_id&gt;</code>
                </label>
                <input id="token" className={inputClass} value={token} onChange={(e) => setToken(e.target.value)}
                       placeholder="eyJhbGciOi…" autoComplete="off" spellCheck={false} />
                <Button type="submit" variant="secondary" className="w-full" disabled={!token.trim()} icon={<KeyRound size={16} />}>
                  Continue
                </Button>
              </form>
            </details>
          )}
        </div>
      </motion.div>
    </main>
  );
}
