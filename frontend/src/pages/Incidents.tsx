import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Field, Modal, Severity, Status } from "../components/ui";
import { api } from "../lib/api";
import { ago, label, SEVERITIES } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useAuth } from "../lib/store";

export const LIFECYCLE = ["new", "triaged", "investigating", "containment", "resolution", "closed"];

export default function Incidents() {
  const can = useAuth((s) => s.can);
  const nav = useNavigate();
  const [f, setF] = useState({ status: [] as string[], mine: false, q: "" });
  const { data, error } = useApi<any>("/incidents", { ...f, limit: 100 }, { live: true });
  const pb = useApi<any>("/incidents/playbooks");
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ title: "", summary: "", severity: "medium", playbook_key: "" });
  const act = useAction();

  return (
    <div className="space-y-4">
      <PageHeader title="Incidents" sub="NEW → TRIAGED → INVESTIGATING → CONTAINMENT → RESOLUTION → CLOSED"
        actions={can("incidents:write") && <button className="btn-primary" onClick={() => setOpen(true)}>New incident</button>} />
      <Card>
        <div className="flex flex-wrap items-center gap-2">
          <input className="input max-w-xs" placeholder="Search title or INC-12" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} />
          {LIFECYCLE.map((s) => (
            <button key={s} className={f.status.includes(s) ? "btn-primary !py-1 text-xs" : "btn-ghost !py-1 text-xs"}
              onClick={() => setF({ ...f, status: f.status.includes(s) ? f.status.filter((x) => x !== s) : [...f.status, s] })}>{s.toUpperCase()}</button>
          ))}
          <label className="ml-2 flex items-center gap-2 text-sm text-slate-400"><input type="checkbox" checked={f.mine} onChange={(e) => setF({ ...f, mine: e.target.checked })} /> Assigned to me</label>
        </div>
      </Card>
      <ErrorBox error={error} />
      <Card pad={false}>
        {data?.items.length ? (
          <table className="w-full">
            <thead><tr>{["Severity", "Incident", "Status", "Lead", "Alerts", "Checklist", "Opened"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>
              {data.items.map((i: any) => (
                <tr key={i.id} className="tr">
                  <td className="td"><Severity value={i.severity} /></td>
                  <td className="td"><Link to={`/incidents/${i.id}`} className="font-medium text-slate-200 hover:text-accent">{i.title}</Link>
                    <div className="mono text-xs text-slate-500">INC-{i.short_id}{i.playbook_key && ` · ${label(i.playbook_key)}`}</div></td>
                  <td className="td"><Status value={i.status} /></td>
                  <td className="td text-sm text-slate-400">{i.lead_name ?? "—"}</td>
                  <td className="td mono">{i.alert_count}</td>
                  <td className="td">
                    <div className="h-1.5 w-20 overflow-hidden rounded-full bg-ink-700"><div className="h-full bg-emerald-400" style={{ width: `${i.checklist_progress[1] ? (100 * i.checklist_progress[0]) / i.checklist_progress[1] : 0}%` }} /></div>
                    <div className="mt-1 text-[11px] text-slate-500">{i.checklist_progress[0]}/{i.checklist_progress[1]}</div>
                  </td>
                  <td className="td text-xs text-slate-500">{ago(i.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <Empty>No incidents. Escalate an alert or create one manually.</Empty>}
      </Card>
      <Modal open={open} onClose={() => setOpen(false)} title="New incident">
        <Field label="Title"><input className="input" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} /></Field>
        <Field label="Summary"><textarea className="input h-20" value={form.summary} onChange={(e) => setForm({ ...form, summary: e.target.value })} /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Severity"><select className="input" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></Field>
          <Field label="Playbook"><select className="input" value={form.playbook_key} onChange={(e) => setForm({ ...form, playbook_key: e.target.value })}>
            <option value="">None</option>{Object.entries(pb.data?.playbooks ?? {}).map(([k, v]: any) => <option key={k} value={k}>{v.name}</option>)}</select></Field>
        </div>
        <ErrorBox error={act.error} />
        <button className="btn-primary" disabled={act.busy || form.title.length < 3}
          onClick={() => act.run(() => api("/incidents", { body: { ...form, playbook_key: form.playbook_key || null } }), (r: any) => nav(`/incidents/${r.id}`))}>Create</button>
      </Modal>
    </div>
  );
}
