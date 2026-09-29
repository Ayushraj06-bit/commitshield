import "./index.css";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import { StrictMode, Suspense, lazy, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes, useLocation, useOutlet } from "react-router";
import { AppShell } from "./components/AppShell";
import { ToastProvider } from "./components/Toast";
import { ErrorState, Skeleton } from "./components/ui";
import { ApiError } from "./lib/api";
import { pageVariants } from "./lib/motion";
import { useMe } from "./lib/queries";

// Pages load on demand (the charts library only ships with the Overview).
const AuditLog = lazy(() => import("./pages/AuditLog").then((m) => ({ default: m.AuditLog })));
const Exceptions = lazy(() => import("./pages/Exceptions").then((m) => ({ default: m.Exceptions })));
const Login = lazy(() => import("./pages/Login").then((m) => ({ default: m.Login })));
const NotFound = lazy(() => import("./pages/NotFound").then((m) => ({ default: m.NotFound })));
const Overview = lazy(() => import("./pages/Overview").then((m) => ({ default: m.Overview })));
const PolicyEditor = lazy(() => import("./pages/PolicyEditor").then((m) => ({ default: m.PolicyEditor })));
const Repositories = lazy(() => import("./pages/Repositories").then((m) => ({ default: m.Repositories })));
const RepositoryDetail = lazy(() => import("./pages/RepositoryDetail").then((m) => ({ default: m.RepositoryDetail })));
const ScanDetail = lazy(() => import("./pages/ScanDetail").then((m) => ({ default: m.ScanDetail })));
const Settings = lazy(() => import("./pages/Settings").then((m) => ({ default: m.Settings })));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      refetchOnWindowFocus: false,
      // Don't retry answers that won't change: signed out, forbidden, not found.
      retry: (count, error) => !(error instanceof ApiError && [401, 403, 404, 422].includes(error.status)) && count < 2,
    },
  },
});

function PageFallback() {
  return (
    <div className="space-y-4 p-8" role="status" aria-label="Loading page">
      <Skeleton className="h-8 w-64" />
      <Skeleton className="h-64 w-full" />
    </div>
  );
}

function RequireSession({ children }: { children: ReactNode }) {
  const me = useMe();
  if (me.isPending) {
    return (
      <div className="grid min-h-screen place-items-center" role="status" aria-label="Loading">
        <Skeleton className="h-10 w-48" />
      </div>
    );
  }
  if (me.error instanceof ApiError && me.error.status === 401) return <Navigate to="/login" replace />;
  if (me.error) return <div className="p-8"><ErrorState error={me.error} retry={() => me.refetch()} /></div>;
  return <AppShell>{children}</AppShell>;
}

/** The shell stays mounted; only the page fades + slides 8px on navigation. */
function AnimatedOutlet() {
  const location = useLocation();
  const outlet = useOutlet();
  return (
    <AnimatePresence mode="wait">
      <motion.div key={location.pathname} variants={pageVariants} initial="initial" animate="animate" exit="exit">
        <Suspense fallback={<PageFallback />}>{outlet}</Suspense>
      </motion.div>
    </AnimatePresence>
  );
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route element={<RequireSession><AnimatedOutlet /></RequireSession>}>
        <Route path="/" element={<Overview />} />
        <Route path="/repositories" element={<Repositories />} />
        <Route path="/repositories/:id" element={<RepositoryDetail />} />
        <Route path="/repositories/:id/policy" element={<PolicyEditor />} />
        <Route path="/scans/:id" element={<ScanDetail />} />
        <Route path="/exceptions" element={<Exceptions />} />
        <Route path="/audit" element={<AuditLog />} />
        <Route path="/settings" element={<Settings />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <MotionConfig reducedMotion="user">
        <ToastProvider>
          <BrowserRouter>
            <Suspense fallback={<PageFallback />}>
              <AppRoutes />
            </Suspense>
          </BrowserRouter>
        </ToastProvider>
      </MotionConfig>
    </QueryClientProvider>
  </StrictMode>,
);
