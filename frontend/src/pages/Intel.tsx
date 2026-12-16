import { useState } from "react";
import { Link } from "react-router-dom";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Field, Modal, Pager, Severity, Status, Tabs } from "../components/ui";
import { api } from "../lib/api";
import { ago, dt, label } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useAuth } from "../lib/store";

const REP: Record<string, string> = { malicious: "critical", suspicious: "medium", benign: "informational", unknown: "low" };

export default function Intel() {
  const can = useAuth((s) => s.can);
  const [tab, setTab] = useState<"indicators" | "sources" | "lookup">("indicators");
  const [f, setF] = useState({ q: "", reputation: "", include_expired: false, offset: 0 });
  const ind = useApi<any>("/intel/indicators", { ...f, limit: 50 });
  const srcs = useApi<any[]>("/intel/sources");
  const [lookupValue, setLookupValue] = useState("");
  const [lookup, setLookup] = useState<any>(null);
  const [modal, setModal] = useState<null | "indicator" | "source" | "import">(null);
  const [form, setForm] = useState<any>({ value: "", reputation: "malicious", confidence: 70, ttl_days: 30, source_id: "", tags: "",
    name: "", provider: "manual", reference_url: "https://", default_confidence: 50, fmt: "plain", file: null as File | null });
  const act = useAction();

  return (
    <div className="space-y-4">
      <PageHeader title="Threat intelligence" sub="Indicator enrichment from documented feeds. Matches raise alert risk and explain why — SENTINELX never blocks automatically."
        actions={<Tabs value={tab} onChange={setTab} tabs={[["indicators", "Indicators"], ["sources", "Feeds"], ["lookup", "Lookup"]]} />} />
      <ErrorBox error={act.error ?? ind.error} />

      {tab === "indicators" && (
        <>
          <Card>
            <div className="flex flex-wrap items-center gap-2">
              <input className="input max-w-xs" placeholder="Filter value…" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value, offset: 0 })} />
              <select className="input w-40" value={f.reputation} onChange={(e) => setF({ ...f, reputation: e.target.value, offset: 0 })}>
                <option value="">Any reputation</option>{Object.keys(REP).map((r) => <option key={r}>{r}</option>)}</select>
              <label className="flex items-center gap-2 text-sm text-slate-400"><input type="checkbox" checked={f.include_expired} onChange={(e) => setF({ ...f, include_expired: e.target.checked })} /> Include expired</label>
              <div className="flex-1" />
              {can("intel:write") && <button className="btn-primary" onClick={() => setModal("indicator")}>Add indicator</button>}
            </div>
          </Card>
          <Card pad={false}>
            {ind.data?.items.length ? (
              <>
                <table className="w-full"><thead><tr>{["Type", "Indicator", "Reputation", "Confidence", "Source", "Last checked", "Expires", "Alerts", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
                  <tbody>{ind.data.items.map((i: any) => (
                    <tr key={i.id} className={i.expired ? "tr opacity-50" : "tr"}>
                      <td className="td text-xs uppercase text-slate-500">{i.type}</td>
                      <td className="td mono text-xs text-slate-200">{i.value}{i.tags.length > 0 && <div className="mt-0.5 text-[11px] text-slate-500">{i.tags.join(", ")}</div>}</td>
                      <td className="td"><Severity value={REP[i.reputation]} /> <span className="text-xs text-slate-400">{i.reputation}</span></td>
                      <td className="td mono">{i.confidence}%</td><td className="td text-xs text-slate-400">{i.source}</td>
                      <td className="td text-xs text-slate-500">{ago(i.last_checked_at)}</td><td className="td text-xs text-slate-500">{i.expires_at ? dt(i.expires_at) : "never"}</td>
                      <td className="td"><button className="text-xs text-accent" onClick={async () => { setTab("lookup"); setLookupValue(i.value); setLookup(await api("/intel/lookup", { params: { value: i.value } })); }}>{i.related_alerts}</button></td>
                      <td className="td">{can("intel:write") && <button className="text-xs text-red-400" onClick={() => act.run(() => api(`/intel/indicators/${i.id}`, { method: "DELETE" }), ind.reload)}>Remove</button>}</td>
                    </tr>))}</tbody></table>
                <Pager total={ind.data.total} limit={50} offset={f.offset} onChange={(o) => setF({ ...f, offset: o })} />
              </>
            ) : <Empty>No indicators. Add one manually or import a feed file.</Empty>}
          </Card>
        </>
      )}

      {tab === "sources" && (
        <Card pad={false} actions={can("intel:write") && <button className="btn-primary" onClick={() => setModal("source")}>Add feed</button>} title="Threat sources">
          <table className="w-full"><thead><tr>{["Feed", "Provider", "Default confidence", "Indicators", "Last sync", "Status", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{srcs.data?.map((s) => (
              <tr key={s.id} className="tr">
                <td className="td">{s.name}<div className="mono text-[11px] text-slate-500"><a href={s.reference_url} target="_blank" rel="noreferrer noopener" className="hover:text-accent">{s.reference_url}</a></div></td>
                <td className="td text-xs">{s.provider}</td><td className="td mono">{s.default_confidence}%</td><td className="td mono">{s.indicator_count}</td>
                <td className="td text-xs text-slate-500">{ago(s.last_sync_at)}</td><td className="td">{s.last_sync_status ? <Status value={s.last_sync_status === "ok" ? "healthy" : "failing"} /> : "—"}</td>
                <td className="td space-x-2 text-right">{can("intel:write") && <>
                  <button className="btn-ghost !py-1 text-xs" onClick={() => { setForm({ ...form, source_id: s.id }); setModal("import"); }}>Import file</button>
                  {s.provider === "http_feed" && <button className="btn-ghost !py-1 text-xs" onClick={() => act.run(() => api(`/intel/sources/${s.id}/sync`, { method: "POST" }), srcs.reload)}>Sync now</button>}
                </>}</td>
              </tr>))}</tbody></table>
        </Card>
      )}

      {tab === "lookup" && (
        <Card>
          <form className="flex gap-2" onSubmit={async (e) => { e.preventDefault(); await act.run(() => api("/intel/lookup", { params: { value: lookupValue } }), setLookup); }}>
            <input className="input mono" placeholder="IP, domain, URL, sha256 or email" value={lookupValue} onChange={(e) => setLookupValue(e.target.value)} />
            <button className="btn-primary">Look up</button>
          </form>
          {lookup && (
            <div className="mt-4 space-y-3">
              <div className="text-sm text-slate-400">{label(lookup.type)} <span className="mono text-slate-200">{lookup.value}</span> — {lookup.matches.length} match(es)</div>
              {lookup.matches.map((m: any) => (
                <div key={m.id} className="rounded-lg border border-ink-700 bg-ink-850 p-3 text-sm">
                  <b className="text-slate-200">{m.source}</b>: {m.reputation} · {m.confidence}% · last checked {dt(m.last_checked_at)}{m.expired && <span className="ml-2 text-amber-300">(expired)</span>}
                  <div className="mt-1 text-xs text-slate-500">History: {m.history.slice(0, 5).map((h: any) => `${h.at.slice(0, 10)} ${h.reputation}/${h.confidence}`).join(" · ")}</div>
                </div>
              ))}
              <div className="label">Related alerts</div>
              {lookup.related_alerts.length ? lookup.related_alerts.map((a: any) => <Link key={a.id} to={`/alerts/${a.id}`} className="block text-sm text-accent">ALR-{a.short_id} {a.title}</Link>) : <p className="text-sm text-slate-500">None.</p>}
              <p className="text-xs text-slate-500">{lookup.note}</p>
            </div>
          )}
        </Card>
      )}

      <Modal open={modal === "indicator"} onClose={() => setModal(null)} title="Add indicator">
        <Field label="Source"><select className="input" value={form.source_id} onChange={(e) => setForm({ ...form, source_id: e.target.value })}><option value="">Choose…</option>{srcs.data?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></Field>
        <Field label="Value (IP, domain, URL, sha256, email)"><input className="input mono" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} /></Field>
        <div className="grid grid-cols-3 gap-3">
          <Field label="Reputation"><select className="input" value={form.reputation} onChange={(e) => setForm({ ...form, reputation: e.target.value })}>{Object.keys(REP).map((r) => <option key={r}>{r}</option>)}</select></Field>
          <Field label="Confidence %"><input type="number" min={0} max={100} className="input" value={form.confidence} onChange={(e) => setForm({ ...form, confidence: +e.target.value })} /></Field>
          <Field label="Expires (days)"><input type="number" min={1} className="input" value={form.ttl_days} onChange={(e) => setForm({ ...form, ttl_days: +e.target.value })} /></Field>
        </div>
        <Field label="Tags (comma separated)"><input className="input" value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} /></Field>
        <button className="btn-primary" disabled={!form.source_id || !form.value} onClick={() => act.run(() => api("/intel/indicators", { body: {
          source_id: form.source_id, value: form.value, reputation: form.reputation, confidence: form.confidence, ttl_days: form.ttl_days,
          tags: form.tags.split(",").map((t: string) => t.trim()).filter(Boolean) } }), () => { setModal(null); ind.reload(); })}>Add</button>
      </Modal>
      <Modal open={modal === "source"} onClose={() => setModal(null)} title="Add threat feed">
        <Field label="Name"><input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
        <Field label="Provider" hint="'http_feed' enables scheduled URL sync of a plain/CSV/JSON feed at the reference URL"><select className="input" value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value })}><option value="manual">manual</option><option value="http_feed">http_feed</option></select></Field>
        <Field label="Reference / feed URL (documentation or terms of use)"><input className="input mono" value={form.reference_url} onChange={(e) => setForm({ ...form, reference_url: e.target.value })} /></Field>
        <Field label="Default confidence %"><input type="number" className="input" value={form.default_confidence} onChange={(e) => setForm({ ...form, default_confidence: +e.target.value })} /></Field>
        <button className="btn-primary" onClick={() => act.run(() => api("/intel/sources", { body: { name: form.name, provider: form.provider, reference_url: form.reference_url, default_confidence: form.default_confidence } }), () => { setModal(null); srcs.reload(); })}>Create</button>
      </Modal>
      <Modal open={modal === "import"} onClose={() => setModal(null)} title="Import indicators from file">
        <Field label="Format"><select className="input" value={form.fmt} onChange={(e) => setForm({ ...form, fmt: e.target.value })}>
          <option value="plain">Plain text (one per line, # comments)</option><option value="csv">CSV (value[,confidence,reputation,tags])</option><option value="json">JSON list or STIX 2 bundle</option></select></Field>
        <input type="file" className="text-sm" onChange={(e) => setForm({ ...form, file: e.target.files?.[0] ?? null })} />
        <button className="btn-primary" disabled={!form.file} onClick={() => { const fd = new FormData(); fd.append("file", form.file!);
          act.run(() => api(`/intel/sources/${form.source_id}/import?fmt=${form.fmt}`, { form: fd }), () => { setModal(null); ind.reload(); srcs.reload(); }); }}>Import</button>
      </Modal>
    </div>
  );
}
