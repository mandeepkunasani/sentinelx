import { ArrowLeft, Info } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Field, Json, Modal, Origin, Risk, Severity, Spinner, Status } from "../components/ui";
import { api } from "../lib/api";
import { ago, dt, label } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useAuth } from "../lib/store";

export default function AlertDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const can = useAuth((s) => s.can);
  const { data: a, error, reload } = useApi<any>(`/alerts/${id}`, undefined, { live: true });
  const users = useApi<any[]>(can("users:read") ? "/admin/users" : null);
  const act = useAction();
  const [modal, setModal] = useState<null | "resolve" | "escalate" | "assign">(null);
  const [form, setForm] = useState({ outcome: "true_positive", resolution: "", comment: "", create_incident: true, user_id: "" });
  const [comment, setComment] = useState("");
  const [eventOpen, setEventOpen] = useState<any>(null);

  if (error) return <ErrorBox error={error} />;
  if (!a) return <Spinner />;
  const write = can("alerts:write");
  const open = ["new", "acknowledged", "investigating", "escalated"].includes(a.status);
  const post = (path: string, body?: unknown, after?: (r: any) => void) =>
    act.run(() => api(`/alerts/${a.id}/${path}`, { method: "POST", body }), (r) => { setModal(null); reload(); after?.(r); });
  const ex = a.explanation;

  return (
    <div className="space-y-5">
      <button className="flex items-center gap-1 text-sm text-slate-500 hover:text-slate-200" onClick={() => nav(-1)}><ArrowLeft className="h-4 w-4" /> Back</button>
      <PageHeader title={a.title} sub={`ALR-${a.short_id} · ${label(a.category)} · first seen ${dt(a.first_seen_at)} · last seen ${ago(a.last_seen_at)}`}
        actions={write && (
          <>
            {a.status === "new" && <button className="btn-ghost" disabled={act.busy} onClick={() => post("acknowledge")}>Acknowledge</button>}
            {open && a.status !== "investigating" && <button className="btn-ghost" disabled={act.busy} onClick={() => post("status", { status: "investigating" })}>Investigate</button>}
            {open && <button className="btn-ghost" onClick={() => setModal("assign")}>Assign</button>}
            {open && a.status !== "escalated" && <button className="btn-ghost" onClick={() => setModal("escalate")}>Escalate</button>}
            {open && <button className="btn-primary" onClick={() => setModal("resolve")}>Resolve</button>}
            {!open && a.status !== "suppressed" && <button className="btn-ghost" onClick={() => post("status", { status: "investigating" })}>Reopen</button>}
          </>
        )} />
      <ErrorBox error={act.error} />

      <div className="grid gap-5 xl:grid-cols-3">
        <div className="space-y-5 xl:col-span-2">
          <Card title="Why this alert fired">
            <div className="flex flex-wrap items-center gap-4 border-b border-ink-700/60 pb-4">
              <Severity value={a.severity} /><Status value={a.status} /><Risk value={a.risk_score} />
              <span className="text-sm text-slate-400">Entity <span className="mono text-slate-200">{a.entity_type}={a.entity_value}</span></span>
              {a.occurrence_count > 1 && <span className="text-sm text-amber-300">{a.occurrence_count} occurrences merged</span>}
            </div>
            <p className="mt-4 text-sm text-slate-300">{ex.rule_description || ex.summary}</p>
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <div>
                <div className="label">Detection factors</div>
                <table className="w-full text-sm">
                  <tbody>
                    {Object.entries(ex.latest_factors ?? ex.factors ?? {}).filter(([, v]) => typeof v !== "object" || Array.isArray(v)).map(([k, v]) => (
                      <tr key={k} className="border-t border-ink-700/40"><td className="py-1 pr-3 text-slate-500">{label(k)}</td><td className="mono py-1 text-slate-200">{Array.isArray(v) ? (v as any[]).map((x) => (typeof x === "object" ? `${x.feature}(z=${x.z})` : x)).join(", ") : String(v)}</td></tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div>
                <div className="label">Risk score breakdown ({a.risk_score}/100)</div>
                {ex.risk_breakdown?.map((p: any) => (
                  <div key={p.factor} className="flex items-center justify-between border-t border-ink-700/40 py-1 text-sm">
                    <span className="text-slate-400">{p.detail}</span><span className="mono text-slate-200">+{p.points}</span>
                  </div>
                ))}
              </div>
            </div>
            {ex.intel && (
              <div className="mt-4 rounded-lg border border-red-500/30 bg-red-500/5 p-3 text-sm text-red-200">
                Threat intel: {ex.intel.source} lists this indicator as <b>{ex.intel.reputation}</b> ({ex.intel.confidence}% confidence).
                Enrichment only — nothing is blocked automatically.
              </div>
            )}
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-ink-600 bg-ink-850 p-3 text-xs text-slate-400">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
              <span>Detector confidence <span className="mono text-slate-200">{a.detector_confidence?.toFixed(2)}</span>. {a.confidence_note}</span>
            </div>
          </Card>

          <Card title={`Evidence events (${a.events.length})`} pad={false}>
            {a.events.length ? (
              <div className="max-h-[420px] overflow-y-auto">
                <table className="w-full">
                  <thead className="sticky top-0 bg-ink-900"><tr>{["Time", "Action", "Source → Dest", "User / Host", "Description"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
                  <tbody>
                    {a.events.map((e: any) => (
                      <tr key={e.id} className="tr cursor-pointer" onClick={() => setEventOpen(e)}>
                        <td className="td mono whitespace-nowrap text-xs">{dt(e.event_time)}</td>
                        <td className="td text-xs">{e.action} <Origin value={e.origin} /></td>
                        <td className="td mono text-xs">{e.src_ip ?? "—"}{e.dst_ip && ` → ${e.dst_ip}`}{e.network?.dst_port ? `:${e.network.dst_port}` : ""}</td>
                        <td className="td text-xs">{e.username ?? "—"} <span className="text-slate-500">{e.hostname}</span></td>
                        <td className="td max-w-sm truncate text-xs text-slate-400">{e.description}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : <Empty>No evidence events linked.</Empty>}
          </Card>

          <Card title="History & comments">
            <ol className="space-y-3">
              {[...a.history].reverse().map((h: any, i: number) => (
                <li key={i} className="flex gap-3 text-sm">
                  <span className="mono w-36 shrink-0 text-xs text-slate-500">{dt(h.at)}</span>
                  <span className="text-slate-300">
                    {h.action === "comment" ? <><b className="text-slate-200">{h.author}</b>: {h.body}</> :
                      h.action === "status" ? <>Status {label(h.from)} → <b>{label(h.to)}</b>{h.comment && <span className="text-slate-500"> — {h.comment}</span>}</> :
                        h.action === "merged" ? <span className="text-slate-500">New occurrence merged</span> :
                          h.action === "feedback" ? <>Feedback: <b>{label(h.verdict)}</b></> :
                            label(h.action)}
                  </span>
                </li>
              ))}
            </ol>
            {write && (
              <div className="mt-4 flex gap-2">
                <input className="input" placeholder="Add an analyst comment…" value={comment} onChange={(e) => setComment(e.target.value)} />
                <button className="btn-primary" disabled={!comment || act.busy} onClick={() => post("comments", { body: comment }, () => setComment(""))}>Comment</button>
              </div>
            )}
          </Card>
        </div>

        <div className="space-y-5">
          <Card title="Details">
            <dl className="space-y-2 text-sm">
              {[["Rule", <>{a.rule.name} <span className="text-slate-500">v{a.rule.version}</span></>], ["Rule key", <span className="mono">{a.rule.key}</span>],
                ["Rule type", label(a.rule.type)], ["MITRE ATT&CK", a.rule.mitre?.join(", ") || "—"], ["Assignee", a.assignee_name ?? "Unassigned"],
                ["Model", a.model_version ? `${a.model_version.model} v${a.model_version.version}` : "—"], ["Resolution", a.resolution ?? "—"]].map(([k, v]) => (
                <div key={String(k)} className="flex justify-between gap-3 border-b border-ink-700/40 pb-2"><dt className="text-slate-500">{k}</dt><dd className="text-right text-slate-200">{v}</dd></div>
              ))}
            </dl>
            {write && (
              <div className="mt-4 flex gap-2">
                <button className="btn-ghost flex-1 text-xs" onClick={() => post("feedback", { verdict: "true_positive" })}>👍 True positive</button>
                <button className="btn-ghost flex-1 text-xs" onClick={() => post("feedback", { verdict: "false_positive" })}>👎 False positive</button>
              </div>
            )}
          </Card>
          <Card title="Incidents">
            {a.incidents.length ? a.incidents.map((i: any) => (
              <Link key={i.id} to={`/incidents/${i.id}`} className="block text-sm text-accent">INC-{i.short_id} {i.title} <Status value={i.status} /></Link>
            )) : <p className="text-sm text-slate-500">Not linked to an incident.</p>}
          </Card>
          <Card title={`Related alerts (${a.related_alerts.length})`} pad={false}>
            {a.related_alerts.length ? a.related_alerts.map((r: any) => (
              <Link key={r.id} to={`/alerts/${r.id}`} className="block border-t border-ink-700/40 px-4 py-2 text-sm hover:bg-ink-800">
                <div className="flex items-center justify-between"><Severity value={r.severity} /><span className="text-xs text-slate-500">{ago(r.created_at)}</span></div>
                <div className="mt-1 text-slate-300">{r.title}</div>
              </Link>
            )) : <Empty>None</Empty>}
          </Card>
        </div>
      </div>

      <Modal open={modal === "resolve"} onClose={() => setModal(null)} title="Resolve alert">
        <Field label="Outcome">
          <select className="input" value={form.outcome} onChange={(e) => setForm({ ...form, outcome: e.target.value })}>
            <option value="true_positive">True positive — real malicious or policy-violating activity</option>
            <option value="benign">Benign — real activity, expected/authorized</option>
            <option value="false_positive">False positive — detector was wrong (feeds rule tuning)</option>
          </select>
        </Field>
        <Field label="Resolution notes"><textarea className="input h-24" value={form.resolution} onChange={(e) => setForm({ ...form, resolution: e.target.value })} /></Field>
        <button className="btn-primary" disabled={act.busy || form.resolution.length < 3} onClick={() => post("resolve", { outcome: form.outcome, resolution: form.resolution })}>Resolve</button>
      </Modal>
      <Modal open={modal === "escalate"} onClose={() => setModal(null)} title="Escalate alert">
        <p className="text-sm text-slate-400">Raises severity one level and notifies investigators and security administrators.</p>
        <Field label="Reason"><textarea className="input h-20" value={form.comment} onChange={(e) => setForm({ ...form, comment: e.target.value })} /></Field>
        {can("incidents:write") && (
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={form.create_incident} onChange={(e) => setForm({ ...form, create_incident: e.target.checked })} /> Open an incident from this alert</label>
        )}
        <button className="btn-danger" disabled={act.busy} onClick={() => post("escalate", { comment: form.comment, create_incident: form.create_incident && can("incidents:write") },
          (r) => r.incident_id && nav(`/incidents/${r.incident_id}`))}>Escalate</button>
      </Modal>
      <Modal open={modal === "assign"} onClose={() => setModal(null)} title="Assign alert">
        <select className="input" value={form.user_id} onChange={(e) => setForm({ ...form, user_id: e.target.value })}>
          <option value="">Unassigned</option>
          {(users.data ?? []).filter((u) => u.is_active && u.permissions.includes("alerts:write")).map((u) => <option key={u.id} value={u.id}>{u.full_name} ({u.role})</option>)}
        </select>
        {!users.data && <p className="text-xs text-slate-500">You can assign to yourself; listing colleagues requires users:read.</p>}
        <div className="flex gap-2">
          <button className="btn-primary" onClick={() => post("assign", { user_id: form.user_id || null })}>Save</button>
          <button className="btn-ghost" onClick={() => post("assign", { user_id: useAuth.getState().me?.id })}>Assign to me</button>
        </div>
      </Modal>
      <Modal open={!!eventOpen} onClose={() => setEventOpen(null)} title="Event" wide>
        {eventOpen && <Json value={eventOpen} />}
      </Modal>
    </div>
  );
}
