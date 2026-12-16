import { Download } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Field, Json, Modal, Origin, Pager, Severity, Spinner, tooltipStyle } from "../components/ui";
import { api, download } from "../lib/api";
import { dt, label, SEVERITIES } from "../lib/format";
import { useApi } from "../lib/hooks";
import { useAuth } from "../lib/store";

const CATS = ["authentication", "network", "web", "ids", "process", "application", "system", "file"];

export default function Investigate() {
  const can = useAuth((s) => s.can);
  const [draft, setDraft] = useState({ q: "", ip: "", username: "", start: "", end: "", category: [] as string[], severity: [] as string[], origin: "" });
  const [f, setF] = useState({ ...draft, offset: 0 });
  const params = { ...f, start: f.start ? new Date(f.start).toISOString() : undefined, end: f.end ? new Date(f.end).toISOString() : undefined, limit: 50 };
  const { data, error, loading } = useApi<any>("/events/search", params);
  const [selected, setSelected] = useState<any>(null);
  const [related, setRelated] = useState<any>(null);
  const [entity, setEntity] = useState<string>("");
  const history = useApi<any>(entity ? "/events/entity/history" : null, { value: entity, days: 7 });
  const [incident, setIncident] = useState("");
  const [incErr, setIncErr] = useState<string | null>(null);

  const openEvent = async (e: any) => {
    setSelected(await api(`/events/${e.id}`));
    setRelated(await api(`/events/${e.id}/related`));
  };
  const toggle = (k: "category" | "severity", v: string) => setDraft({ ...draft, [k]: draft[k].includes(v) ? draft[k].filter((x) => x !== v) : [...draft[k], v] });

  return (
    <div className="space-y-4">
      <PageHeader title="Investigate" sub={`Search security events · backend: ${data?.backend ?? "…"}`}
        actions={<>
          <input className="input w-40" placeholder="INC-12" value={incident} onChange={(e) => setIncident(e.target.value)}
            onKeyDown={async (e) => { if (e.key === "Enter") { try { const r = await api(`/events/lookup/incident/${incident.replace(/\D/g, "")}`); window.location.href = `/incidents/${r.id}`; } catch (er: any) { setIncErr(er.message); } } }} />
          {can("events:export") && <button className="btn-ghost" onClick={() => download("/events/export/csv", params, "sentinelx-events.csv")}><Download className="h-4 w-4" /> Export CSV</button>}
        </>} />
      <ErrorBox error={incErr} />
      <Card>
        <form className="grid gap-3 md:grid-cols-6" onSubmit={(e) => { e.preventDefault(); setF({ ...draft, offset: 0 }); }}>
          <Field label="Text"><input className="input" value={draft.q} onChange={(e) => setDraft({ ...draft, q: e.target.value })} placeholder="description, user, host…" /></Field>
          <Field label="IP address"><input className="input mono" value={draft.ip} onChange={(e) => setDraft({ ...draft, ip: e.target.value })} /></Field>
          <Field label="Username"><input className="input" value={draft.username} onChange={(e) => setDraft({ ...draft, username: e.target.value })} /></Field>
          <Field label="From"><input type="datetime-local" className="input" value={draft.start} onChange={(e) => setDraft({ ...draft, start: e.target.value })} /></Field>
          <Field label="To"><input type="datetime-local" className="input" value={draft.end} onChange={(e) => setDraft({ ...draft, end: e.target.value })} /></Field>
          <Field label="Data origin"><select className="input" value={draft.origin} onChange={(e) => setDraft({ ...draft, origin: e.target.value })}>
            <option value="">All</option><option value="ingested">Ingested</option><option value="synthetic">Synthetic</option><option value="dataset">Dataset</option></select></Field>
          <div className="flex flex-wrap gap-1 md:col-span-4">
            {CATS.map((c) => <button type="button" key={c} onClick={() => toggle("category", c)} className={draft.category.includes(c) ? "btn-primary !py-0.5 text-xs" : "btn-ghost !py-0.5 text-xs"}>{label(c)}</button>)}
            <span className="mx-1 border-l border-ink-600" />
            {SEVERITIES.map((s) => <button type="button" key={s} onClick={() => toggle("severity", s)} className={draft.severity.includes(s) ? "btn-primary !py-0.5 text-xs" : "btn-ghost !py-0.5 text-xs"}>{label(s)}</button>)}
          </div>
          <div className="flex items-end justify-end gap-2 md:col-span-2">{loading && <Spinner />}<button className="btn-primary">Search</button></div>
        </form>
      </Card>
      <ErrorBox error={error} />
      <Card pad={false}>
        {data?.items.length ? (
          <>
            <table className="w-full">
              <thead><tr>{["Time", "Sev", "Category / action", "Source → Destination", "User", "Host", "Description"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
              <tbody>
                {data.items.map((e: any) => (
                  <tr key={e.id} className="tr cursor-pointer" onClick={() => openEvent(e)}>
                    <td className="td mono whitespace-nowrap text-xs">{dt(e.event_time)}</td>
                    <td className="td"><Severity value={e.severity} /></td>
                    <td className="td text-xs">{label(e.category)}<div className="text-slate-500">{e.action} <Origin value={e.origin} /></div></td>
                    <td className="td mono text-xs">
                      {e.src_ip ? <button className="text-accent hover:underline" onClick={(x) => { x.stopPropagation(); setEntity(e.src_ip); }}>{e.src_ip}</button> : "—"}
                      {e.dst_ip && <> → {e.dst_ip}{e.network?.dst_port ? `:${e.network.dst_port}` : ""}</>}
                    </td>
                    <td className="td text-xs">{e.username ? <button className="text-accent hover:underline" onClick={(x) => { x.stopPropagation(); setEntity(e.username); }}>{e.username}</button> : "—"}</td>
                    <td className="td text-xs text-slate-400">{e.hostname ?? "—"}</td>
                    <td className="td max-w-md truncate text-xs text-slate-400">{e.description}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <Pager total={data.total} limit={50} offset={f.offset} onChange={(o) => setF({ ...f, offset: o })} />
          </>
        ) : <Empty>{loading ? "Searching…" : "No events match."}</Empty>}
      </Card>

      <Modal open={!!selected} onClose={() => { setSelected(null); setRelated(null); }} title="Event detail" wide>
        {selected && (
          <>
            {selected.alerts?.length > 0 && (
              <div className="text-sm">Cited by: {selected.alerts.map((a: any) => <Link key={a.id} to={`/alerts/${a.id}`} className="mr-2 text-accent">ALR-{a.short_id}</Link>)}</div>
            )}
            <Json value={selected} />
            <div className="label">Related events (±15 min, same IP / user / host)</div>
            <div className="max-h-64 overflow-y-auto rounded-lg border border-ink-700">
              {related?.items.length ? related.items.map((r: any) => (
                <div key={r.id} className="flex gap-3 border-b border-ink-700/50 px-3 py-1.5 text-xs">
                  <span className="mono text-slate-500">{dt(r.event_time)}</span><span className="text-slate-300">{r.action}</span>
                  <span className="mono text-slate-400">{r.src_ip}{r.dst_ip && ` → ${r.dst_ip}`}</span><span className="truncate text-slate-500">{r.description}</span>
                </div>
              )) : <Empty>None</Empty>}
            </div>
          </>
        )}
      </Modal>
      <Modal open={!!entity} onClose={() => setEntity("")} title={`Entity history · ${entity} · last 7 days`} wide>
        {history.data ? (
          <>
            <div className="h-48">
              <ResponsiveContainer>
                <BarChart data={Object.values(history.data.daily.reduce((m: any, d: any) => { (m[d.day] ??= { day: d.day.slice(5, 10) })[d.category] = d.count; return m; }, {}))}>
                  <XAxis dataKey="day" stroke="#475569" fontSize={11} /><YAxis stroke="#475569" fontSize={11} width={30} /><Tooltip {...tooltipStyle} />
                  {CATS.map((c, i) => <Bar key={c} dataKey={c} stackId="a" fill={["#22d3ee", "#a78bfa", "#f472b6", "#34d399", "#fbbf24", "#60a5fa", "#fb7185", "#4ade80"][i]} />)}
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="max-h-64 overflow-y-auto">
              {history.data.recent.map((r: any) => (
                <div key={r.id} className="flex gap-3 border-b border-ink-700/50 py-1 text-xs"><span className="mono text-slate-500">{dt(r.event_time)}</span><span>{r.action}</span><span className="truncate text-slate-500">{r.description}</span></div>
              ))}
            </div>
          </>
        ) : <Spinner />}
      </Modal>
    </div>
  );
}
