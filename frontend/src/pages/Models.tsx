import { useEffect, useState } from "react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Field, Modal, Spinner, Status, tooltipStyle } from "../components/ui";
import { api } from "../lib/api";
import { dt, label, pct } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useAuth } from "../lib/store";

const f3 = (v?: number | null) => (v === null || v === undefined ? "—" : v.toFixed(3));

function Confusion({ c }: { c: any }) {
  const cell = (v: number, good: boolean) => (
    <div className={`rounded-md p-3 text-center ${good ? "bg-emerald-500/10 text-emerald-200" : "bg-red-500/10 text-red-200"}`}>
      <div className="mono text-lg">{v.toLocaleString()}</div>
    </div>);
  return (
    <div className="grid grid-cols-[auto_1fr_1fr] items-center gap-2 text-xs">
      <span /><span className="text-center text-slate-500">pred benign</span><span className="text-center text-slate-500">pred attack</span>
      <span className="text-slate-500">benign</span>{cell(c.tn, true)}{cell(c.fp, false)}
      <span className="text-slate-500">attack</span>{cell(c.fn, false)}{cell(c.tp, true)}
    </div>
  );
}

export default function Models() {
  const can = useAuth((s) => s.can);
  const models = useApi<any[]>("/models");
  const [sel, setSel] = useState<string | null>(null);
  const version = useApi<any>(sel ? `/models/versions/${sel}` : null);
  const act = useAction();
  const [job, setJob] = useState<any>(null);
  const [modal, setModal] = useState<null | "approve" | "rollback" | "threshold">(null);
  const [form, setForm] = useState({ note: "", threshold: "", min_recall: 0.5, max_fpr: 0.05 });

  useEffect(() => {
    if (!job || job.status !== "running") return;
    const t = setInterval(async () => {
      const j = await api(`/models/train/${job.id}`);
      setJob(j);
      if (j.status !== "running") models.reload();
    }, 3000);
    return () => clearInterval(t);
  }, [job, models]);

  const v = version.data;
  const m = v?.metrics;
  const approve = can("models:approve");
  const vpost = (path: string, body: unknown) => act.run(() => api(`/models/versions/${sel}/${path}`, { body }), () => { setModal(null); version.reload(); models.reload(); });

  return (
    <div className="space-y-5">
      <PageHeader title="Detection models" sub="Candidate → validated → production. Production requires an explicit, audited human approval; nothing retrains or deploys automatically."
        actions={approve && <>
          <button className="btn-ghost" onClick={() => act.run(() => api("/models/monitoring/run", { method: "POST" }), () => version.reload())}>Run drift check</button>
          <button className="btn-primary" disabled={job?.status === "running"} onClick={() => act.run(() => api("/models/train", { body: { dataset: "synthetic" } }), setJob)}>
            {job?.status === "running" ? <><Spinner /> Training…</> : "Train on synthetic data"}</button>
        </>} />
      <ErrorBox error={act.error ?? models.error} />
      {job && job.status !== "running" && (
        <div className={`rounded-lg border px-4 py-2 text-sm ${job.status === "succeeded" ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200" : "border-red-500/30 bg-red-500/10 text-red-200"}`}>
          Training job {job.id}: {job.status}{job.versions && ` — registered ${job.versions.length} candidate versions`}{job.error && ` — ${job.error}`}
        </div>
      )}
      <div className="grid gap-5 xl:grid-cols-[360px_1fr]">
        <div className="space-y-3">
          {models.data?.map((mo) => (
            <Card key={mo.id} title={mo.name} pad={false} actions={mo.production_version ? <Status value="production" /> : <span className="text-xs text-slate-500">no production</span>}>
              <div className="px-4 py-2 text-xs text-slate-500">{label(mo.algorithm)} · {mo.task}{mo.rules.length > 0 && ` · used by ${mo.rules.map((r: any) => r.key).join(", ")}`}</div>
              {mo.versions.length ? mo.versions.map((ve: any) => (
                <button key={ve.id} onClick={() => setSel(ve.id)} className={`flex w-full items-center justify-between border-t border-ink-700/40 px-4 py-2 text-left text-sm hover:bg-ink-800 ${sel === ve.id ? "bg-accent/5" : ""}`}>
                  <span>v{ve.version} <span className="text-xs text-slate-500">{ve.training_dataset}</span></span>
                  <span className="flex items-center gap-2"><span className="mono text-xs text-slate-400">F1 {f3(ve.summary.f1)}</span><Status value={ve.stage} /></span>
                </button>)) : <Empty>Not trained yet.</Empty>}
            </Card>
          ))}
        </div>
        <div>
          {!sel ? <Card><Empty>Select a model version to see its evaluation report.</Empty></Card> : !v ? <Spinner /> : (
            <div className="space-y-5">
              <Card title={`${v.model.name} v${v.version}`} actions={<>
                <Status value={v.stage} />
                {approve && v.stage === "candidate" && <button className="btn-ghost" onClick={() => vpost("validate", { min_recall: form.min_recall, max_false_positive_rate: form.max_fpr })}>Validate</button>}
                {approve && v.stage === "validated" && <button className="btn-primary" onClick={() => setModal("approve")}>Approve for production</button>}
                {approve && v.stage !== "production" && (v.approved_at || v.stage === "validated") && v.stage !== "candidate" &&
                  <button className="btn-ghost" onClick={() => setModal("rollback")}>Roll back to this</button>}
                {approve && <button className="btn-ghost" onClick={() => setModal("threshold")}>Threshold</button>}
              </>}>
                <div className="grid gap-3 text-sm sm:grid-cols-4">
                  {[["Precision", f3(m.precision)], ["Recall", f3(m.recall)], ["F1", f3(m.f1)], ["ROC-AUC", f3(m.roc_auc)], ["PR-AUC", f3(m.pr_auc)],
                    ["False-positive rate", pct(m.false_positive_rate, 2)], ["False-negative rate", pct(m.false_negative_rate, 2)],
                    ["Inference", `${m.inference_ms_per_row_batch} ms/row`]].map(([k, val]) => (
                    <div key={k} className="rounded-lg border border-ink-700 bg-ink-850 p-3"><div className="text-[11px] uppercase tracking-wider text-slate-500">{k}</div><div className="mono mt-1 text-lg text-slate-100">{val}</div></div>
                  ))}
                </div>
                <p className="mt-3 text-xs text-slate-500">
                  Held-out <b>test hosts</b> never seen in training ({v.feature_schema.split?.test?.hosts} hosts, {v.feature_schema.split?.test?.rows?.toLocaleString()} flows).
                  Threshold rule: {m.threshold_rule}{v.decision_threshold !== null && ` · override ${v.decision_threshold}`}. Dataset: {v.training_dataset}.
                  Benchmark/synthetic results overstate real-world performance — see the evaluation report limitations.
                </p>
                {m.approval && <p className="mt-2 text-xs text-emerald-300">Approved {dt(m.approval.at)} by {m.approval.by}: “{m.approval.note}”</p>}
                {m.validation_checks && (
                  <ul className="mt-2 space-y-0.5 text-xs">{m.validation_checks.checks.map((c: any) => <li key={c.check} className={c.passed ? "text-emerald-300" : "text-red-300"}>{c.passed ? "✓" : "✗"} {c.check}{c.value !== undefined && ` (${f3(c.value)})`}</li>)}</ul>
                )}
              </Card>
              <div className="grid gap-5 lg:grid-cols-2">
                <Card title="Confusion matrix (test)"><Confusion c={m.confusion_matrix} /></Card>
                <Card title="Recall by attack type (test)">
                  <div className="h-48">
                    <ResponsiveContainer>
                      <BarChart data={Object.entries(m.per_attack_type).filter(([k]) => k !== "benign").map(([k, x]: any) => ({ k, recall: x.recall }))}>
                        <XAxis dataKey="k" stroke="#475569" fontSize={11} tickFormatter={label} /><YAxis domain={[0, 1]} stroke="#475569" fontSize={11} width={30} />
                        <Tooltip {...tooltipStyle} formatter={(x: any) => pct(x)} /><Bar dataKey="recall" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                  <p className="text-xs text-slate-500">Benign FPR on test: {pct(m.per_attack_type.benign?.false_positive_rate, 2)}</p>
                </Card>
              </div>
              <div className="grid gap-5 lg:grid-cols-2">
                <Card title="Tuning (cross-validation on training hosts)">
                  <pre className="mono overflow-auto text-xs text-slate-300">{JSON.stringify(m.tuning, null, 2)}</pre>
                </Card>
                <Card title="Feature importance">
                  {m.feature_importances ? m.feature_importances.slice(0, 10).map(([n, val]: [string, number]) => (
                    <div key={n} className="flex items-center gap-2 py-0.5 text-xs">
                      <span className="w-48 truncate text-slate-400">{n}</span>
                      <div className="h-1.5 flex-1 rounded bg-ink-700"><div className="h-full rounded bg-violet-400" style={{ width: `${(100 * val) / m.feature_importances[0][1]}%` }} /></div>
                      <span className="mono w-12 text-right text-slate-500">{val.toFixed(3)}</span>
                    </div>)) : <p className="text-sm text-slate-500">Not available for {label(v.model.algorithm)}.</p>}
                </Card>
              </div>
              <Card title="Production monitoring (feature drift, PSI)" pad={false}>
                {v.monitoring.length ? (
                  <table className="w-full"><thead><tr>{["Snapshot", "Predictions", "Positive rate", "Max PSI", "Drift", "Top drifting features"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
                    <tbody>{v.monitoring.map((s: any) => (
                      <tr key={s.created_at} className="tr"><td className="td text-xs">{dt(s.created_at)}</td><td className="td mono">{s.n}</td><td className="td mono">{pct(s.positive_rate)}</td>
                        <td className="td mono">{s.max_psi.toFixed(3)}</td><td className="td">{s.drift ? <Status value="failing" /> : <Status value="healthy" />}</td>
                        <td className="td mono text-xs text-slate-400">{Object.entries(s.feature_psi).sort((a: any, b: any) => b[1] - a[1]).slice(0, 3).map(([k, x]: any) => `${k} ${x.toFixed(2)}`).join(", ")}</td></tr>))}
                    </tbody></table>) : <Empty>No monitoring snapshots yet (needs ≥200 production predictions).</Empty>}
              </Card>
            </div>
          )}
        </div>
      </div>
      <Modal open={modal === "approve"} onClose={() => setModal(null)} title="Approve for production">
        <p className="text-sm text-slate-400">The current production version (if any) is archived. This decision is recorded with your name in the audit log.</p>
        <Field label="Approval note (what did you review?)"><textarea className="input h-20" value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} /></Field>
        <button className="btn-primary" disabled={form.note.length < 5} onClick={() => vpost("approve", { note: form.note })}>Approve</button>
      </Modal>
      <Modal open={modal === "rollback"} onClose={() => setModal(null)} title="Roll back to this version">
        <Field label="Reason"><textarea className="input h-20" value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} /></Field>
        <button className="btn-danger" disabled={form.note.length < 5} onClick={() => act.run(() => api(`/models/${v.model.id}/rollback`, { body: { version_id: v.id, note: form.note } }), () => { setModal(null); version.reload(); models.reload(); })}>Roll back</button>
      </Modal>
      <Modal open={modal === "threshold"} onClose={() => setModal(null)} title="Decision threshold">
        <p className="text-sm text-slate-400">{v?.metrics.threshold_rule}. For classifiers enter a probability cut-off (0–1); for anomaly models enter the benign-traffic percentile to alert above (e.g. 0.995). Leave empty for the trained default.</p>
        <input className="input mono" value={form.threshold} onChange={(e) => setForm({ ...form, threshold: e.target.value })} placeholder={String(v?.decision_threshold ?? "")} />
        <button className="btn-primary" onClick={() => act.run(() => api(`/models/versions/${sel}/threshold`, { method: "PUT", body: { decision_threshold: form.threshold === "" ? null : Number(form.threshold) } }), () => { setModal(null); version.reload(); })}>Save</button>
      </Modal>
    </div>
  );
}
