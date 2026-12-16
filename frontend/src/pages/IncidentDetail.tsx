import clsx from "clsx";
import { ArrowLeft, Check, Download } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Field, Modal, Risk, Severity, Spinner, Status } from "../components/ui";
import { api, download } from "../lib/api";
import { dt, label } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useAuth } from "../lib/store";
import { LIFECYCLE } from "./Incidents";

const NEXT: Record<string, string[]> = {
  new: ["triaged"], triaged: ["investigating"], investigating: ["containment", "resolution"],
  containment: ["resolution", "investigating"], resolution: ["closed", "investigating"], closed: ["investigating"],
};

export default function IncidentDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const can = useAuth((s) => s.can);
  const { data: inc, error, reload } = useApi<any>(`/incidents/${id}`, undefined, { live: true });
  const users = useApi<any[]>(can("users:read") ? "/admin/users" : null);
  const pb = useApi<any>("/incidents/playbooks");
  const act = useAction();
  const [note, setNote] = useState("");
  const [modal, setModal] = useState<null | "close" | "action" | "assign" | "evidence">(null);
  const [f, setF] = useState({ resolution_notes: "", force: false, action: "request_credential_rotation", target: "", reason: "",
    confirm: false, user_id: "", role: "lead", kind: "event", ref: "", description: "" });

  if (error) return <ErrorBox error={error} />;
  if (!inc) return <Spinner />;
  const write = can("incidents:write");
  const post = (path: string, body: unknown, ok?: () => void) =>
    act.run(() => api(`/incidents/${inc.id}/${path}`, { body }), () => { setModal(null); reload(); ok?.(); });
  const transition = (to: string) => (to === "closed" ? setModal("close") : post("transition", { to }));
  const step = LIFECYCLE.indexOf(inc.status);

  return (
    <div className="space-y-5">
      <button className="flex items-center gap-1 text-sm text-slate-500 hover:text-slate-200" onClick={() => nav(-1)}><ArrowLeft className="h-4 w-4" /> Back</button>
      <PageHeader title={inc.title} sub={`INC-${inc.short_id} · opened ${dt(inc.created_at)} · lead ${inc.lead_name ?? "unassigned"}${inc.playbook ? ` · ${inc.playbook}` : ""}`}
        actions={<>
          <Severity value={inc.severity} />
          {can("events:export") && <button className="btn-ghost" onClick={() => download(`/incidents/${inc.id}/report`, { fmt: "md" }, `INC-${inc.short_id}.md`)}><Download className="h-4 w-4" /> Report</button>}
          {write && <button className="btn-ghost" onClick={() => setModal("assign")}>Assign</button>}
          {can("playbooks:execute") && inc.status !== "closed" && <button className="btn-danger" onClick={() => setModal("action")}>Response action</button>}
        </>} />
      <ErrorBox error={act.error} />

      <Card>
        <div className="flex items-center">
          {LIFECYCLE.map((s, i) => (
            <div key={s} className="flex flex-1 items-center">
              <div className={clsx("flex h-8 w-8 items-center justify-center rounded-full border text-xs font-semibold",
                i < step ? "border-emerald-500 bg-emerald-500/20 text-emerald-300" : i === step ? "border-accent bg-accent/20 text-accent" : "border-ink-600 text-slate-600")}>
                {i < step ? <Check className="h-4 w-4" /> : i + 1}
              </div>
              <div className={clsx("ml-2 text-xs font-semibold tracking-wider", i === step ? "text-slate-100" : "text-slate-500")}>{s.toUpperCase()}</div>
              {i < LIFECYCLE.length - 1 && <div className={clsx("mx-3 h-px flex-1", i < step ? "bg-emerald-500/50" : "bg-ink-600")} />}
            </div>
          ))}
        </div>
        {write && (
          <div className="mt-4 flex flex-wrap gap-2 border-t border-ink-700/60 pt-4">
            <span className="self-center text-xs text-slate-500">Move to:</span>
            {NEXT[inc.status].filter((s) => (s !== "closed" && inc.status !== "closed") || can("incidents:close")).map((s) => (
              <button key={s} className={s === "closed" ? "btn-primary" : "btn-ghost"} disabled={act.busy} onClick={() => transition(s)}>{s.toUpperCase()}</button>
            ))}
          </div>
        )}
      </Card>

      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          {inc.summary && <Card title="Summary"><p className="whitespace-pre-wrap text-sm text-slate-300">{inc.summary}</p></Card>}
          <Card title="Timeline">
            <ol className="relative space-y-4 border-l border-ink-600 pl-5">
              {inc.timeline.map((n: any) => (
                <li key={n.id} className="relative">
                  <span className={clsx("absolute -left-[25px] top-1 h-2.5 w-2.5 rounded-full",
                    n.kind === "status_change" ? "bg-accent" : n.kind === "action" ? "bg-red-400" : n.kind === "evidence" ? "bg-violet-400" : n.kind === "note" ? "bg-emerald-400" : "bg-slate-500")} />
                  <div className="text-xs text-slate-500">{dt(n.created_at)} · {n.author ?? "system"} · {label(n.kind)}</div>
                  <div className="mt-0.5 whitespace-pre-wrap text-sm text-slate-200">{n.body}</div>
                </li>
              ))}
            </ol>
            {write && (
              <div className="mt-5 flex gap-2">
                <textarea className="input h-16" placeholder="Investigation note…" value={note} onChange={(e) => setNote(e.target.value)} />
                <button className="btn-primary self-end" disabled={!note || act.busy} onClick={() => post("notes", { body: note }, () => setNote(""))}>Add</button>
              </div>
            )}
          </Card>
          <Card title={`Related alerts (${inc.alerts.length})`} pad={false}>
            {inc.alerts.length ? (
              <table className="w-full"><tbody>
                {inc.alerts.map((a: any) => (
                  <tr key={a.id} className="tr">
                    <td className="td w-24"><Severity value={a.severity} /></td>
                    <td className="td"><Link to={`/alerts/${a.id}`} className="text-slate-200 hover:text-accent">{a.title}</Link><div className="mono text-xs text-slate-500">ALR-{a.short_id}</div></td>
                    <td className="td w-28"><Risk value={a.risk_score} /></td><td className="td w-28"><Status value={a.status} /></td>
                  </tr>
                ))}
              </tbody></table>
            ) : <Empty>No alerts linked.</Empty>}
          </Card>
          <Card title="Evidence" actions={write && <button className="btn-ghost !py-1 text-xs" onClick={() => setModal("evidence")}>Add evidence</button>}>
            {inc.evidence_refs.length ? (
              <ul className="space-y-2 text-sm">
                {inc.evidence_refs.map((e: any, i: number) => (
                  <li key={i} className="rounded-lg border border-ink-700 bg-ink-850 p-2">
                    <span className="chip mr-2 border-violet-500/40 text-violet-300">{e.kind}</span>
                    <span className="mono text-xs text-slate-300">{e.ref}</span> <span className="text-slate-400">{e.description}</span>
                    {e.sha256 && <div className="mono mt-1 text-[11px] text-slate-500">sha256 {e.sha256}</div>}
                    {e.items && <div className="mt-1 text-[11px] text-slate-500">{e.items.length} events hashed · by {e.added_by}</div>}
                  </li>
                ))}
              </ul>
            ) : <p className="text-sm text-slate-500">No evidence recorded yet.</p>}
          </Card>
        </div>
        <div className="space-y-5">
          <Card title="Investigation checklist" actions={write && (
            <select className="input !w-auto !py-1 text-xs" value="" onChange={(e) => e.target.value && post("playbook", { key: e.target.value })}>
              <option value="">+ Playbook</option>{Object.entries(pb.data?.playbooks ?? {}).map(([k, v]: any) => <option key={k} value={k}>{v.name}</option>)}
            </select>)}>
            {inc.checklist.length ? (
              <ul className="space-y-2">
                {inc.checklist.map((c: any, i: number) => (
                  <li key={i}>
                    <label className="flex cursor-pointer items-start gap-2 text-sm">
                      <input type="checkbox" className="mt-1" disabled={!write || act.busy} checked={c.done}
                        onChange={(e) => act.run(() => api(`/incidents/${inc.id}/checklist/${i}`, { body: { done: e.target.checked } }), reload)} />
                      <span className={c.done ? "text-slate-500 line-through" : "text-slate-200"}>{c.step}</span>
                    </label>
                    {c.done_by && <div className="ml-6 text-[11px] text-slate-600">{c.done_by} · {dt(c.done_at)}</div>}
                  </li>
                ))}
              </ul>
            ) : <p className="text-sm text-slate-500">Apply a playbook to get a checklist.</p>}
          </Card>
          <Card title="Assignments">
            {inc.assignments.map((a: any, i: number) => (
              <div key={i} className={clsx("flex justify-between border-b border-ink-700/40 py-1.5 text-sm", a.unassigned_at && "text-slate-600 line-through")}>
                <span>{a.user_name}</span><span className="text-xs uppercase text-slate-500">{a.role}</span>
              </div>
            ))}
          </Card>
          {inc.resolution_notes && <Card title="Resolution"><p className="whitespace-pre-wrap text-sm text-slate-300">{inc.resolution_notes}</p></Card>}
        </div>
      </div>

      <Modal open={modal === "close"} onClose={() => setModal(null)} title="Close incident">
        <Field label="Resolution notes (required)"><textarea className="input h-28" value={f.resolution_notes || inc.resolution_notes || ""} onChange={(e) => setF({ ...f, resolution_notes: e.target.value })} /></Field>
        {inc.checklist.some((c: any) => !c.done) && (
          <label className="flex items-center gap-2 text-sm text-amber-300"><input type="checkbox" checked={f.force} onChange={(e) => setF({ ...f, force: e.target.checked })} /> Close with open checklist steps</label>
        )}
        <ErrorBox error={act.error} />
        <button className="btn-primary" disabled={act.busy} onClick={() => post("transition", { to: "closed", resolution_notes: f.resolution_notes || inc.resolution_notes, force: f.force })}>Close incident</button>
      </Modal>
      <Modal open={modal === "action"} onClose={() => setModal(null)} title="Request a response action">
        <p className="text-xs text-slate-400">Actions are recorded on the incident, notified to security administrators and, if configured, sent to your organization's automation webhook. Targets must be accounts or hosts observed in your own monitored systems.</p>
        <Field label="Action"><select className="input" value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })}>
          {Object.keys(pb.data?.actions ?? {}).map((k) => <option key={k} value={k}>{label(k)}</option>)}</select></Field>
        {pb.data?.actions?.[f.action]?.target && (
          <Field label={`Target ${pb.data.actions[f.action].target}`}><input className="input mono" value={f.target} onChange={(e) => setF({ ...f, target: e.target.value })} /></Field>)}
        <Field label="Reason"><textarea className="input h-20" value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} /></Field>
        <label className="flex items-center gap-2 text-sm text-red-300"><input type="checkbox" checked={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.checked })} /> I confirm this action is authorized for a system my organization controls</label>
        <ErrorBox error={act.error} />
        <button className="btn-danger" disabled={!f.confirm || f.reason.length < 5 || act.busy}
          onClick={() => post("actions", { action: f.action, target: f.target || null, reason: f.reason, confirm: f.confirm }, () => setF({ ...f, confirm: false, reason: "" }))}>Submit action</button>
      </Modal>
      <Modal open={modal === "assign"} onClose={() => setModal(null)} title="Assign incident">
        <Field label="User"><select className="input" value={f.user_id} onChange={(e) => setF({ ...f, user_id: e.target.value })}>
          <option value="">Choose…</option>{(users.data ?? []).filter((u) => u.is_active).map((u) => <option key={u.id} value={u.id}>{u.full_name} ({u.role})</option>)}</select></Field>
        <Field label="Role"><select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}><option value="lead">Lead</option><option value="support">Support</option></select></Field>
        <ErrorBox error={act.error} />
        <button className="btn-primary" disabled={!f.user_id} onClick={() => post("assign", { user_id: f.user_id, role: f.role })}>Assign</button>
      </Modal>
      <Modal open={modal === "evidence"} onClose={() => setModal(null)} title="Add evidence reference">
        <Field label="Kind"><select className="input" value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>{["event", "alert", "file", "url", "note"].map((k) => <option key={k}>{k}</option>)}</select></Field>
        <Field label="Reference" hint={f.kind === "event" ? "Event ID — its content is hashed (sha256) at the time it's added" : undefined}><input className="input mono" value={f.ref} onChange={(e) => setF({ ...f, ref: e.target.value })} /></Field>
        <Field label="Description"><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        <ErrorBox error={act.error} />
        <button className="btn-primary" disabled={!f.ref} onClick={() => post("evidence", { kind: f.kind, ref: f.ref, description: f.description })}>Add</button>
      </Modal>
    </div>
  );
}
