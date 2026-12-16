import clsx from "clsx";
import {
  Activity, Bell, BrainCircuit, FileWarning, Gauge, LogOut, Network, Search, Settings, ShieldAlert,
  ShieldCheck, Siren,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { ago } from "../lib/format";
import { disconnectLive } from "../lib/socket";
import { useAuth, useLive } from "../lib/store";

const NAV = [
  { to: "/", label: "Overview", icon: Gauge, perm: "events:read" },
  { to: "/alerts", label: "Alerts", icon: Siren, perm: "alerts:read" },
  { to: "/incidents", label: "Incidents", icon: FileWarning, perm: "incidents:read" },
  { to: "/investigate", label: "Investigate", icon: Search, perm: "events:read" },
  { to: "/network", label: "Network", icon: Network, perm: "events:read" },
  { to: "/intel", label: "Threat Intel", icon: ShieldAlert, perm: "intel:read" },
  { to: "/models", label: "Models", icon: BrainCircuit, perm: "models:read" },
  { to: "/admin", label: "Administration", icon: Settings, perm: "sources:read" },
];

export default function Layout() {
  const { me, can, logout } = useAuth();
  const { connected, unread, setUnread, events } = useLive();
  const [open, setOpen] = useState(false);
  const [items, setItems] = useState<any[]>([]);
  const nav = useNavigate();

  useEffect(() => {
    api("/notifications", { params: { limit: 20 } }).then((r) => { setUnread(r.unread); setItems(r.items); }).catch(() => {});
  }, [open, setUnread, events.length]);

  const doLogout = async () => {
    try { await api("/auth/logout", { method: "POST" }); } catch { /* already gone */ }
    disconnectLive();
    logout();
    nav("/login");
  };

  return (
    <div className="flex h-full">
      <aside className="flex w-60 shrink-0 flex-col border-r border-ink-700/70 bg-ink-900/60">
        <Link to="/" className="flex items-center gap-2.5 px-5 py-5">
          <ShieldCheck className="h-6 w-6 text-accent" />
          <div>
            <div className="text-[15px] font-bold tracking-[0.18em] text-slate-100">SENTINELX</div>
            <div className="text-[10px] uppercase tracking-widest text-slate-500">Security Operations</div>
          </div>
        </Link>
        <nav className="flex-1 space-y-0.5 px-3">
          {NAV.filter((n) => can(n.perm)).map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === "/"}
              className={({ isActive }) => clsx("flex items-center gap-3 rounded-lg px-3 py-2 text-sm",
                isActive ? "bg-accent/10 text-accent" : "text-slate-400 hover:bg-ink-800 hover:text-slate-200")}>
              <Icon className="h-4 w-4" /> {label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-ink-700/70 p-4 text-xs">
          <div className="flex items-center gap-2 text-slate-400">
            <span className={clsx("h-2 w-2 rounded-full", connected ? "bg-emerald-400 shadow-[0_0_8px] shadow-emerald-400" : "bg-slate-600")} />
            {connected ? "Live stream connected" : "Live stream offline"}
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-end gap-3 border-b border-ink-700/70 bg-ink-900/40 px-6">
          <div className="relative">
            <button className="btn-ghost relative" onClick={() => setOpen((o) => !o)} aria-label="Notifications">
              <Bell className="h-4 w-4" />
              {unread > 0 && <span className="absolute -right-1.5 -top-1.5 rounded-full bg-red-500 px-1.5 text-[10px] font-bold text-white">{unread}</span>}
            </button>
            {open && (
              <div className="card absolute right-0 z-40 mt-2 w-96 overflow-hidden">
                <div className="card-h">
                  <span className="card-t">Notifications</span>
                  <button className="text-xs text-accent" onClick={async () => { await api("/notifications/read-all", { method: "POST" }); setUnread(0); setOpen(false); }}>
                    Mark all read
                  </button>
                </div>
                <div className="max-h-96 overflow-y-auto">
                  {items.length === 0 && <div className="p-6 text-center text-sm text-slate-500">Nothing yet</div>}
                  {items.map((n) => (
                    <button key={n.id} className={clsx("block w-full border-t border-ink-700/50 px-4 py-3 text-left hover:bg-ink-800", !n.read_at && "bg-accent/5")}
                      onClick={async () => { await api(`/notifications/${n.id}/read`, { method: "POST" }); setOpen(false); if (n.link) nav(n.link); }}>
                      <div className="text-sm text-slate-200">{n.title}</div>
                      <div className="mt-0.5 line-clamp-2 text-xs text-slate-500">{n.body}</div>
                      <div className="mt-1 text-[11px] text-slate-600">{ago(n.created_at)}</div>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
          <div className="flex items-center gap-3 border-l border-ink-700 pl-3">
            <div className="text-right">
              <div className="text-sm text-slate-200">{me?.full_name}</div>
              <div className="text-[11px] uppercase tracking-wider text-slate-500">{me?.role.replace(/_/g, " ")}</div>
            </div>
            <Link to="/account" className="btn-ghost" title="Account & MFA"><Activity className="h-4 w-4" /></Link>
            <button className="btn-ghost" onClick={doLogout} title="Sign out"><LogOut className="h-4 w-4" /></button>
          </div>
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto p-6"><Outlet /></main>
      </div>
    </div>
  );
}

export function PageHeader({ title, sub, actions }: { title: string; sub?: string; actions?: React.ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold text-slate-100">{title}</h1>
        {sub && <p className="mt-0.5 text-sm text-slate-500">{sub}</p>}
      </div>
      <div className="flex flex-wrap items-center gap-2">{actions}</div>
    </div>
  );
}

