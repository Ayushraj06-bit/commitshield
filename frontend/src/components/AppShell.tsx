import { AnimatePresence, motion } from "framer-motion";
import {
  ChevronsLeft, ChevronsRight, FolderGit2, LayoutDashboard, LogOut, Menu, Moon, ScrollText, Settings, ShieldCheck, Sun, X,
} from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { NavLink, useLocation } from "react-router";
import { api, exitMockMode, mockMode, setDevToken } from "../lib/api";
import { atLeast, useMe } from "../lib/queries";
import type { Role } from "../lib/types";
import { Button, cx } from "./ui";

export function Logo({ compact = false }: { compact?: boolean }) {
  return (
    <span className="flex items-center gap-2.5">
      <img src="/shield.svg" alt="" className="size-8" />
      {!compact && <span className="text-lg font-semibold tracking-tight">Commit<span className="text-gradient">Shield</span></span>}
    </span>
  );
}

const NAV: { to: string; label: string; icon: typeof LayoutDashboard; role?: Role }[] = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/repositories", label: "Repositories", icon: FolderGit2 },
  { to: "/exceptions", label: "Exceptions", icon: ShieldCheck },
  { to: "/audit", label: "Audit log", icon: ScrollText, role: "reviewer" },
  { to: "/settings", label: "Settings", icon: Settings },
];

/** index.html sets the initial theme (saved choice, else the OS preference); only a toggle is saved. */
function useTheme() {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains("dark"));
  const toggle = () => {
    document.documentElement.classList.toggle("dark", !dark);
    try { localStorage.setItem("cs-theme", dark ? "light" : "dark"); } catch { /* ignore */ }
    setDark(!dark);
  };
  return [dark, toggle] as const;
}

export function ThemeToggle({ className }: { className?: string }) {
  const [dark, toggle] = useTheme();
  return (
    <Button variant="ghost" className={className} onClick={toggle} aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
            icon={dark ? <Sun size={18} /> : <Moon size={18} />} />
  );
}

function NavItems({ collapsed, onNavigate }: { collapsed: boolean; onNavigate?: () => void }) {
  const { data: me } = useMe();
  return (
    <ul className="space-y-1">
      {NAV.filter((n) => !n.role || atLeast(me, n.role)).map(({ to, label, icon: Icon }) => (
        <li key={to}>
          <NavLink to={to} end={to === "/"} onClick={onNavigate} title={collapsed ? label : undefined}
                   className={({ isActive }) => cx(
                     "relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors",
                     isActive ? "bg-accent/12 text-ink" : "text-muted hover:bg-raised hover:text-ink",
                     collapsed && "justify-center px-0")}>
            {({ isActive }) => (
              <>
                {isActive && <motion.span layoutId="nav-active" className="bg-gradient-accent absolute inset-y-2 left-0 w-0.5 rounded-full" />}
                <Icon size={18} aria-hidden />
                {!collapsed && <span>{label}</span>}
                {collapsed && <span className="sr-only">{label}</span>}
              </>
            )}
          </NavLink>
        </li>
      ))}
    </ul>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const { data: me } = useMe();
  const [collapsed, setCollapsed] = useState(() => {
    try { return localStorage.getItem("cs-sidebar") === "collapsed"; } catch { return false; }
  });
  const [mobileOpen, setMobileOpen] = useState(false);
  const location = useLocation();
  useEffect(() => setMobileOpen(false), [location.pathname]);

  const toggleCollapsed = () => setCollapsed((c) => {
    try { localStorage.setItem("cs-sidebar", c ? "open" : "collapsed"); } catch { /* ignore */ }
    return !c;
  });

  const logout = async () => {
    if (mockMode) return exitMockMode();
    setDevToken(null);
    await api("/api/auth/logout", { method: "POST" }).catch(() => undefined);
    window.location.assign("/login");
  };

  return (
    <div className="flex min-h-screen">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-lg focus:bg-surface focus:px-3 focus:py-2">
        Skip to content
      </a>

      {/* Desktop sidebar */}
      <aside className={cx("sticky top-0 hidden h-screen shrink-0 flex-col border-r border-line bg-surface/60 p-3 transition-[width] duration-300 md:flex",
                           collapsed ? "w-[4.25rem]" : "w-60")} aria-label="Primary">
        <div className={cx("mb-6 flex h-10 items-center", collapsed ? "justify-center" : "px-2")}><Logo compact={collapsed} /></div>
        <nav className="flex-1"><NavItems collapsed={collapsed} /></nav>
        <Button variant="ghost" onClick={toggleCollapsed} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
                icon={collapsed ? <ChevronsRight size={16} /> : <ChevronsLeft size={16} />}>
          {!collapsed && "Collapse"}
        </Button>
      </aside>

      {/* Mobile sidebar */}
      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-40 md:hidden">
            <motion.div className="absolute inset-0 bg-black/50" onClick={() => setMobileOpen(false)}
                        initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} />
            <motion.aside className="absolute inset-y-0 left-0 w-64 border-r border-line bg-surface p-3" aria-label="Primary"
                          initial={{ x: -32, opacity: 0 }} animate={{ x: 0, opacity: 1 }} exit={{ x: -32, opacity: 0 }}
                          transition={{ duration: 0.22 }}>
              <div className="mb-6 flex items-center justify-between px-2">
                <Logo />
                <Button variant="ghost" onClick={() => setMobileOpen(false)} aria-label="Close menu" icon={<X size={18} />} />
              </div>
              <nav><NavItems collapsed={false} onNavigate={() => setMobileOpen(false)} /></nav>
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      <div className="flex min-w-0 flex-1 flex-col">
        {mockMode && (
          <div className="border-b border-warn/30 bg-warn/10 px-4 py-1.5 text-center text-xs text-warn-ink">
            Mock data mode: nothing here comes from the API. <button className="underline" onClick={exitMockMode}>Exit</button>
          </div>
        )}
        <header className="sticky top-0 z-30 flex h-16 items-center gap-3 border-b border-line bg-canvas/80 px-4 backdrop-blur md:px-8">
          <Button variant="ghost" className="md:hidden" onClick={() => setMobileOpen(true)} aria-label="Open menu" icon={<Menu size={20} />} />
          <div className="md:hidden"><Logo compact /></div>
          <div className="flex-1" />
          <ThemeToggle />
          {me && (
            <div className="flex items-center gap-3 border-l border-line pl-3">
              <div className="hidden text-right sm:block">
                <p className="text-sm font-medium leading-tight">{me.name}</p>
                <p className="text-xs capitalize text-muted">{me.role}</p>
              </div>
              <span className="bg-gradient-accent grid size-9 place-items-center rounded-full text-sm font-semibold text-on-bright" aria-hidden>
                {me.name.slice(0, 1).toUpperCase()}
              </span>
              <Button variant="ghost" onClick={logout} aria-label="Sign out" icon={<LogOut size={18} />} />
            </div>
          )}
        </header>
        <main id="main" className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 md:px-8 md:py-8">{children}</main>
      </div>
    </div>
  );
}
