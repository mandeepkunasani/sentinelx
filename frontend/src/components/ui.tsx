import clsx from "clsx";
import { AlertTriangle, Loader2, X } from "lucide-react";
import { ReactNode, useEffect } from "react";
import { label, SEV_COLOR } from "../lib/format";

export function Card({ title, actions, children, className, pad = true }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  return (
    <section className={clsx("card", className)}>
      {(title || actions) && (
        <header className="card-h">
          <h2 className="card-t">{title}</h2>
          <div className="flex items-center gap-2">{actions}</div>
        </header>
      )}
      <div className={pad ? "p-4" : ""}>{children}</div>
    </section>
  );
}

export function Severity({ value }: { value: string }) {
  const c = SEV_COLOR[value] ?? "#94a3b8";
  return (
    <span className="chip" style={{ color: c, borderColor: `${c}55`, background: `${c}14` }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: c }} />
      {value === "informational" ? "Info" : label(value)}
    </span>
  );
}

const STATUS_TONE: Record<string, string> = {
  new: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10",
  acknowledged: "text-sky-300 border-sky-500/40 bg-sky-500/10",
  investigating: "text-violet-300 border-violet-500/40 bg-violet-500/10",
  escalated: "text-orange-300 border-orange-500/40 bg-orange-500/10",
  resolved: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
  false_positive: "text-slate-300 border-slate-500/40 bg-slate-500/10",
  suppressed: "text-slate-400 border-slate-600/40 bg-slate-600/10",
  triaged: "text-sky-300 border-sky-500/40 bg-sky-500/10",
  containment: "text-orange-300 border-orange-500/40 bg-orange-500/10",
  resolution: "text-teal-300 border-teal-500/40 bg-teal-500/10",
  closed: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
  candidate: "text-slate-300 border-slate-500/40 bg-slate-500/10",
  validated: "text-sky-300 border-sky-500/40 bg-sky-500/10",
  production: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
  archived: "text-slate-500 border-slate-600/40 bg-slate-600/10",
  healthy: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
  degraded: "text-amber-300 border-amber-500/40 bg-amber-500/10",
  failing: "text-red-300 border-red-500/40 bg-red-500/10",
  unknown: "text-slate-400 border-slate-600/40 bg-slate-600/10",
  up: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
  down: "text-red-300 border-red-500/40 bg-red-500/10",
  pending: "text-amber-300 border-amber-500/40 bg-amber-500/10",
  replayed: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10",
  dismissed: "text-slate-400 border-slate-600/40 bg-slate-600/10",
};

export function Status({ value }: { value: string }) {
  return <span className={clsx("chip", STATUS_TONE[value] ?? "border-ink-600 text-slate-300")}>{label(value)}</span>;
}

export function Origin({ value }: { value: string }) {
  if (value === "ingested") return null;
  return <span className="chip border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-300">{value === "synthetic" ? "Synthetic" : "Dataset"}</span>;
}

export function Risk({ value }: { value: number }) {
  const c = value >= 85 ? SEV_COLOR.critical : value >= 65 ? SEV_COLOR.high : value >= 45 ? SEV_COLOR.medium : SEV_COLOR.low;
  return (
    <div className="flex items-center gap-2" title={`Risk score ${value}/100`}>
      <div className="h-1.5 w-14 overflow-hidden rounded-full bg-ink-700">
        <div className="h-full rounded-full" style={{ width: `${value}%`, background: c }} />
      </div>
      <span className="mono tabular-nums" style={{ color: c }}>{value}</span>
    </div>
  );
}

export function Kpi({ label: l, value, sub, tone, icon }: { label: string; value: ReactNode; sub?: ReactNode; tone?: string; icon?: ReactNode }) {
  return (
    <div className="card p-4">
      <div className="flex items-center justify-between text-[11px] font-semibold uppercase tracking-wider text-slate-500">
        {l}{icon}
      </div>
      <div className="mt-2 text-2xl font-semibold tabular-nums" style={tone ? { color: tone } : undefined}>{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-500">{sub}</div>}
    </div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={clsx("h-4 w-4 animate-spin text-slate-400", className)} />;
}

export function ErrorBox({ error }: { error?: string | null }) {
  if (!error) return null;
  return (
    <div className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" /> <span>{error}</span>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-4 py-10 text-center text-sm text-slate-500">{children}</div>;
}

export function Modal({ open, onClose, title, children, wide }: {
  open: boolean; onClose: () => void; title: string; children: ReactNode; wide?: boolean;
}) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-6 backdrop-blur-sm" onMouseDown={onClose}>
      <div className={clsx("card mt-12 w-full", wide ? "max-w-3xl" : "max-w-lg")} onMouseDown={(e) => e.stopPropagation()} role="dialog" aria-label={title}>
        <header className="card-h">
          <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
          <button className="text-slate-500 hover:text-slate-200" onClick={onClose} aria-label="Close"><X className="h-4 w-4" /></button>
        </header>
        <div className="space-y-3 p-4">{children}</div>
      </div>
    </div>
  );
}

export function Field({ label: l, children, hint }: { label: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <label className="block">
      <span className="label">{l}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-slate-500">{hint}</span>}
    </label>
  );
}

export function Tabs<T extends string>({ value, onChange, tabs }: { value: T; onChange: (v: T) => void; tabs: [T, string][] }) {
  return (
    <div className="flex gap-1 rounded-lg border border-ink-700 bg-ink-900 p-1">
      {tabs.map(([k, l]) => (
        <button key={k} onClick={() => onChange(k)}
          className={clsx("rounded-md px-3 py-1 text-sm", value === k ? "bg-ink-700 text-slate-100" : "text-slate-400 hover:text-slate-200")}>
          {l}
        </button>
      ))}
    </div>
  );
}

export function Json({ value }: { value: unknown }) {
  return (
    <pre className="mono max-h-72 overflow-auto rounded-lg border border-ink-700 bg-ink-950 p-3 text-slate-300">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

export function Pager({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (o: number) => void }) {
  if (total <= limit) return <div className="px-4 py-2 text-xs text-slate-500">{total} result{total === 1 ? "" : "s"}</div>;
  return (
    <div className="flex items-center justify-between px-4 py-2 text-xs text-slate-500">
      <span>{offset + 1}–{Math.min(total, offset + limit)} of {total.toLocaleString()}</span>
      <div className="flex gap-2">
        <button className="btn-ghost" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>Prev</button>
        <button className="btn-ghost" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next</button>
      </div>
    </div>
  );
}

export const tooltipStyle = {
  contentStyle: { background: "#0b111b", border: "1px solid #2a3a52", borderRadius: 8, fontSize: 12 },
  labelStyle: { color: "#94a3b8" },
  itemStyle: { color: "#e2e8f0" },
};
