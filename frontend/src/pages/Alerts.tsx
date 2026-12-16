import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Pager, Risk, Severity, Spinner, Status } from "../components/ui";
import { ago, label, SEVERITIES } from "../lib/format";
import { useApi } from "../lib/hooks";
import { useLive } from "../lib/store";

const STATUSES = ["new", "acknowledged", "investigating", "escalated", "resolved", "false_positive"];
const OPEN = ["new", "acknowledged", "investigating", "escalated"];

export default function Alerts() {
  const [sp] = useSearchParams();
  const [f, setF] = useState({ q: sp.get("q") ?? "", status: sp.get("q") ? [] as string[] : OPEN, severity: [] as string[], assignee: "", sort: "-created_at", offset: 0 });
  const { data, error, loading } = useApi<any>("/alerts", { ...f, limit: 50 }, { live: true });
  const live = useLive((s) => s.events.filter((e) => e.type === "alert.created").length);

  const toggle = (k: "status" | "severity", v: string) =>
    setF({ ...f, offset: 0, [k]: f[k].includes(v) ? f[k].filter((x) => x !== v) : [...f[k], v] });

  return (
    <div className="space-y-4">
      <PageHeader title="Alerts" sub={live ? `${live} new alert(s) arrived live this session` : "Risk-scored detections with explanations"} />
      <Card pad>
        <div className="flex flex-wrap items-center gap-3">
          <input className="input max-w-xs" placeholder="Search title, entity or ALR-123" value={f.q}
            onChange={(e) => setF({ ...f, q: e.target.value, offset: 0 })} />
          <div className="flex flex-wrap gap-1">
            {STATUSES.map((s) => (
              <button key={s} onClick={() => toggle("status", s)} className={f.status.includes(s) ? "btn-primary !py-1 text-xs" : "btn-ghost !py-1 text-xs"}>{label(s)}</button>
            ))}
          </div>
          <div className="flex flex-wrap gap-1">
            {SEVERITIES.map((s) => (
              <button key={s} onClick={() => toggle("severity", s)} className={f.severity.includes(s) ? "btn-primary !py-1 text-xs" : "btn-ghost !py-1 text-xs"}>{s === "informational" ? "Info" : label(s)}</button>
            ))}
          </div>
          <select className="input w-40" value={f.assignee} onChange={(e) => setF({ ...f, assignee: e.target.value, offset: 0 })}>
            <option value="">Any assignee</option><option value="me">Assigned to me</option><option value="none">Unassigned</option>
          </select>
          <select className="input w-40" value={f.sort} onChange={(e) => setF({ ...f, sort: e.target.value })}>
            <option value="-created_at">Newest</option><option value="-risk_score">Highest risk</option><option value="-last_seen_at">Last seen</option>
          </select>
          {loading && <Spinner />}
        </div>
      </Card>
      <ErrorBox error={error} />
      <Card pad={false}>
        {data?.items.length ? (
          <>
            <table className="w-full">
              <thead><tr>{["Severity", "Alert", "Category", "Risk", "Status", "Assignee", "Seen"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody>
                {data.items.map((a: any) => (
                  <tr key={a.id} className="tr">
                    <td className="td"><Severity value={a.severity} /></td>
                    <td className="td">
                      <Link to={`/alerts/${a.id}`} className="font-medium text-slate-200 hover:text-accent">{a.title}</Link>
                      <div className="mono mt-0.5 text-xs text-slate-500">ALR-{a.short_id} · {a.entity_type}={a.entity_value}
                        {a.occurrence_count > 1 && <span className="ml-2 text-amber-400">×{a.occurrence_count}</span>}
                        {a.group_id && <span className="ml-2 text-violet-400">grouped</span>}
                        {a.model_version_id && <span className="ml-2 text-cyan-400">ML</span>}</div>
                    </td>
                    <td className="td text-xs text-slate-400">{label(a.category)}</td>
                    <td className="td"><Risk value={a.risk_score} /></td>
                    <td className="td"><Status value={a.status} /></td>
                    <td className="td text-xs text-slate-400">{a.assignee_name ?? "—"}</td>
                    <td className="td text-xs text-slate-500">{ago(a.last_seen_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pager total={data.total} limit={50} offset={f.offset} onChange={(o) => setF({ ...f, offset: o })} />
          </>
        ) : <Empty>{loading ? "Loading…" : "No alerts match these filters."}</Empty>}
      </Card>
    </div>
  );
}
