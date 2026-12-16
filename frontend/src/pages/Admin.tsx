import { Copy, KeyRound, Upload } from "lucide-react";
import { useState } from "react";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Field, Json, Modal, Pager, Severity, Status, Tabs } from "../components/ui";
import { api } from "../lib/api";
import { ago, dt, label, num, SEVERITIES } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useAuth } from "../lib/store";

type Tab = "sources" | "rules" | "users" | "audit" | "dlq" | "health" | "notifications" | "org";
const SOURCE_TYPES = ["linux_auth", "linux_syslog", "windows_security", "web_access", "application", "firewall", "zeek", "suricata", "netflow"];

export default function Admin() {
  const can = useAuth((s) => s.can);
  const tabs: [Tab, string][] = ([["sources", "Sources"], ["rules", "Detection rules"], ["users", "Users & roles"], ["audit", "Audit log"],
    ["dlq", "Dead letters"], ["health", "System health"], ["notifications", "Notification policies"], ["org", "Organization"]] as [Tab, string][])
    .filter(([t]) => ({ users: can("users:read"), audit: can("audit:read"), rules: can("rules:read"), notifications: can("org:admin"), org: can("org:admin") } as any)[t] ?? true);
  const [tab, setTab] = useState<Tab>("sources");
  return (
    <div className="space-y-4">
      <PageHeader title="Administration" actions={<Tabs value={tab} onChange={setTab} tabs={tabs} />} />
      {tab === "sources" && <Sources />}
      {tab === "rules" && <Rules />}
      {tab === "users" && <Users />}
      {tab === "audit" && <Audit />}
      {tab === "dlq" && <DeadLetters />}
      {tab === "health" && <Health />}
      {tab === "notifications" && <Policies />}
      {tab === "org" && <Org />}
    </div>
  );
}

function Sources() {
  const can = useAuth((s) => s.can);
  const { data, reload } = useApi<any[]>("/admin/sources", undefined, { interval: 30000 });
  const act = useAction();
  const [modal, setModal] = useState<null | "new" | "upload">(null);
  const [key, setKey] = useState<string | null>(null);
  const [f, setF] = useState({ name: "", source_type: "linux_auth", hostname: "", description: "", expected_interval_seconds: 300, id: "", origin: "ingested", file: null as File | null });
  const [res, setRes] = useState<any>(null);
  const curl = key && `curl -X POST ${window.location.origin}/api/v1/ingest/events \\\n  -H "X-Source-Key: ${key}" -H "Content-Type: application/json" \\\n  -d '{"events": ["<raw log line or JSON object>"]}'`;
  return (
    <>
      <ErrorBox error={act.error} />
      <Card title="Ingestion sources" pad={false} actions={can("sources:write") && <button className="btn-primary" onClick={() => setModal("new")}>Add source</button>}>
        {data?.length ? (
          <table className="w-full"><thead><tr>{["Source", "Type", "Health", "Last event", "Events 24h", "Expected every", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{data.map((s) => (
              <tr key={s.id} className="tr">
                <td className="td">{s.name}<div className="text-xs text-slate-500">{s.hostname ?? ""} {s.description}</div></td>
                <td className="td mono text-xs">{s.source_type}</td><td className="td"><Status value={s.is_enabled ? s.health : "archived"} /></td>
                <td className="td text-xs text-slate-400">{ago(s.last_event_at)}</td><td className="td mono">{num(s.events_24h)}</td><td className="td text-xs">{s.expected_interval_seconds}s</td>
                <td className="td space-x-1 whitespace-nowrap text-right">{can("sources:write") && <>
                  <button className="btn-ghost !px-2 !py-1" title="Upload a log file" onClick={() => { setF({ ...f, id: s.id }); setRes(null); setModal("upload"); }}><Upload className="h-3.5 w-3.5" /></button>
                  <button className="btn-ghost !px-2 !py-1" title="Rotate ingest key" onClick={() => act.run(() => api(`/admin/sources/${s.id}/rotate-key`, { method: "POST" }), (r: any) => setKey(r.ingest_key))}><KeyRound className="h-3.5 w-3.5" /></button>
                  <button className="btn-ghost !py-1 text-xs" onClick={() => act.run(() => api(`/admin/sources/${s.id}`, { method: "PATCH", body: { is_enabled: !s.is_enabled } }), reload)}>{s.is_enabled ? "Disable" : "Enable"}</button>
                </>}</td>
              </tr>))}</tbody></table>
        ) : <Empty>No sources yet. Add one to get an ingestion key.</Empty>}
      </Card>
      <Modal open={modal === "new"} onClose={() => setModal(null)} title="Add ingestion source">
        <Field label="Name"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="web01 sshd" /></Field>
        <Field label="Type"><select className="input" value={f.source_type} onChange={(e) => setF({ ...f, source_type: e.target.value })}>{SOURCE_TYPES.map((t) => <option key={t}>{t}</option>)}</select></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Hostname (optional)"><input className="input" value={f.hostname} onChange={(e) => setF({ ...f, hostname: e.target.value })} /></Field>
          <Field label="Expected interval (s)"><input type="number" className="input" value={f.expected_interval_seconds} onChange={(e) => setF({ ...f, expected_interval_seconds: +e.target.value })} /></Field>
        </div>
        <Field label="Description"><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        <button className="btn-primary" disabled={f.name.length < 2} onClick={() => act.run(() => api("/admin/sources", { body: { name: f.name, source_type: f.source_type, hostname: f.hostname || null, description: f.description, expected_interval_seconds: f.expected_interval_seconds } }), (r: any) => { setModal(null); setKey(r.ingest_key); reload(); })}>Create</button>
      </Modal>
      <Modal open={!!key} onClose={() => setKey(null)} title="Ingestion key — shown once" wide>
        <p className="text-sm text-amber-300">Copy this key now. Only its hash is stored; it cannot be shown again.</p>
        <div className="flex gap-2"><code className="mono flex-1 break-all rounded-lg border border-ink-600 bg-ink-950 p-3 text-accent">{key}</code>
          <button className="btn-ghost" onClick={() => navigator.clipboard.writeText(key ?? "")}><Copy className="h-4 w-4" /></button></div>
        <div className="label">Example</div><pre className="mono overflow-auto rounded-lg border border-ink-700 bg-ink-950 p-3 text-xs text-slate-300">{curl}</pre>
      </Modal>
      <Modal open={modal === "upload"} onClose={() => setModal(null)} title="Upload a log file">
        <p className="text-xs text-slate-400">Text lines, NDJSON or a JSON array, up to 5 MB. Only upload logs from systems you are authorized to monitor.</p>
        <Field label="Label data as"><select className="input" value={f.origin} onChange={(e) => setF({ ...f, origin: e.target.value })}>
          <option value="ingested">Real ingested logs</option><option value="synthetic">Synthetic / demo traffic</option><option value="dataset">Public dataset replay</option></select></Field>
        <input type="file" className="text-sm" onChange={(e) => setF({ ...f, file: e.target.files?.[0] ?? null })} />
        <button className="btn-primary" disabled={!f.file || act.busy} onClick={() => { const fd = new FormData(); fd.append("file", f.file!);
          act.run(() => api(`/ingest/sources/${f.id}/upload?origin=${f.origin}`, { form: fd }), (r) => { setRes(r); reload(); }); }}>Upload</button>
        {res && <div className="text-sm">Accepted <b className="text-emerald-300">{res.accepted}</b>, rejected <b className="text-red-300">{res.rejected.length}</b>
          {res.rejected.slice(0, 5).map((r: any) => <div key={r.index} className="text-xs text-slate-500">line {r.index + 1}: {r.reason}</div>)}</div>}
      </Modal>
    </>
  );
}

function Rules() {
  const can = useAuth((s) => s.can);
  const { data, reload } = useApi<any[]>("/admin/rules");
  const perf = useApi<any[]>("/analytics/rules");
  const act = useAction();
  const [edit, setEdit] = useState<any>(null);
  const [def, setDef] = useState("");
  const stats = Object.fromEntries((perf.data ?? []).map((p) => [p.key, p]));
  const save = () => {
    let definition;
    try { definition = JSON.parse(def); } catch { act.setError("Definition is not valid JSON"); return; }
    const body = { key: edit.key, name: edit.name, description: edit.description, rule_type: edit.rule_type, severity: edit.severity, definition,
      mitre_techniques: edit.mitre_techniques, suppression_window_seconds: edit.suppression_window_seconds, detection_model_id: edit.detection_model_id, is_enabled: edit.is_enabled };
    act.run(() => (edit.id ? api(`/admin/rules/${edit.id}`, { method: "PUT", body }) : api("/admin/rules", { body })), () => { setEdit(null); reload(); });
  };
  return (
    <>
      <ErrorBox error={act.error} />
      <Card title="Detection rules" pad={false} actions={can("rules:write") && <button className="btn-primary" onClick={() => { setEdit({ key: "", name: "", description: "", rule_type: "threshold", severity: "medium", mitre_techniques: [], suppression_window_seconds: 900, is_enabled: true }); setDef(JSON.stringify({ match: { category: "authentication", action: "login_failed" }, group_by: "src_ip", window_seconds: 300, threshold: 10 }, null, 2)); }}>New rule</button>}>
        <table className="w-full"><thead><tr>{["Rule", "Type", "Severity", "Alerts 30d", "Reviewed precision", "Tuning", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data?.map((r) => (
            <tr key={r.id} className={r.is_enabled ? "tr" : "tr opacity-50"}>
              <td className="td">{r.name}<div className="mono text-[11px] text-slate-500">{r.key} · v{r.version}{r.mitre_techniques.length > 0 && ` · ${r.mitre_techniques.join(", ")}`}</div></td>
              <td className="td text-xs">{label(r.rule_type)}</td><td className="td"><Severity value={r.severity} /></td>
              <td className="td mono">{stats[r.key]?.alerts ?? 0}</td><td className="td mono text-xs">{stats[r.key]?.precision_reviewed ?? "—"}</td>
              <td className="td text-xs">{r.tuning?.suggestion ? (
                <div className="text-amber-300">Suggest threshold {r.tuning.suggestion.current_threshold} → {r.tuning.suggestion.threshold}
                  <div className="text-[11px] text-slate-500">{r.tuning.suggestion.reason}</div>
                  {can("rules:write") && <button className="mt-1 text-accent" onClick={() => act.run(() => api(`/admin/rules/${r.id}/apply-suggestion`, { method: "POST" }), reload)}>Apply</button>}</div>
              ) : r.tuning?.fp_rate !== undefined ? <span className="text-slate-500">FP rate {r.tuning.fp_rate}</span> : "—"}</td>
              <td className="td space-x-1 whitespace-nowrap text-right">{can("rules:write") && <>
                <button className="btn-ghost !py-1 text-xs" onClick={() => act.run(() => api(`/admin/rules/${r.id}/toggle`, { method: "POST" }), reload)}>{r.is_enabled ? "Disable" : "Enable"}</button>
                <button className="btn-ghost !py-1 text-xs" onClick={() => { setEdit(r); setDef(JSON.stringify(r.definition, null, 2)); }}>Edit</button></>}</td>
            </tr>))}</tbody></table>
      </Card>
      <Modal open={!!edit} onClose={() => setEdit(null)} title={edit?.id ? `Edit ${edit.key}` : "New detection rule"} wide>
        {edit && <>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Key"><input className="input mono" disabled={!!edit.id} value={edit.key} onChange={(e) => setEdit({ ...edit, key: e.target.value })} /></Field>
            <Field label="Name"><input className="input" value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></Field>
            <Field label="Type"><select className="input" value={edit.rule_type} disabled={!!edit.id} onChange={(e) => setEdit({ ...edit, rule_type: e.target.value })}>
              {["threshold", "correlation", "indicator_match", "behavioral", "ml"].map((t) => <option key={t}>{t}</option>)}</select></Field>
            <Field label="Severity"><select className="input" value={edit.severity} onChange={(e) => setEdit({ ...edit, severity: e.target.value })}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></Field>
            <Field label="Suppression window (s)"><input type="number" className="input" value={edit.suppression_window_seconds} onChange={(e) => setEdit({ ...edit, suppression_window_seconds: +e.target.value })} /></Field>
            <Field label="MITRE techniques"><input className="input" value={edit.mitre_techniques.join(", ")} onChange={(e) => setEdit({ ...edit, mitre_techniques: e.target.value.split(",").map((x) => x.trim()).filter(Boolean) })} /></Field>
          </div>
          <Field label="Description"><input className="input" value={edit.description} onChange={(e) => setEdit({ ...edit, description: e.target.value })} /></Field>
          <Field label="Definition (JSON)" hint="threshold: match, group_by, window_seconds, threshold, distinct? · correlation: match, group_by, prior{match, window_seconds, threshold} · indicator_match: fields, min_confidence">
            <textarea className="input mono h-48" value={def} onChange={(e) => setDef(e.target.value)} /></Field>
          <ErrorBox error={act.error} />
          <button className="btn-primary" onClick={save}>{edit.id ? "Save as new version" : "Create rule"}</button>
        </>}
      </Modal>
    </>
  );
}

function Users() {
  const can = useAuth((s) => s.can);
  const me = useAuth((s) => s.me);
  const users = useApi<any[]>("/admin/users");
  const roles = useApi<any[]>("/admin/roles");
  const perms = useApi<any[]>("/admin/permissions");
  const act = useAction();
  const [modal, setModal] = useState<null | "user" | "role">(null);
  const [f, setF] = useState({ email: "", full_name: "", role: "soc_analyst", password: "", name: "", description: "", permissions: [] as string[] });
  return (
    <>
      <ErrorBox error={act.error} />
      <Card title="Users" pad={false} actions={can("users:write") && <button className="btn-primary" onClick={() => setModal("user")}>Add user</button>}>
        <table className="w-full"><thead><tr>{["User", "Role", "MFA", "Last login", "Status", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{users.data?.map((u) => (
            <tr key={u.id} className="tr">
              <td className="td">{u.full_name}<div className="text-xs text-slate-500">{u.email}</div></td>
              <td className="td">{can("users:write") && u.id !== me?.id ? (
                <select className="input !w-auto !py-1 text-xs" value={u.role} onChange={(e) => act.run(() => api(`/admin/users/${u.id}`, { method: "PATCH", body: { role: e.target.value } }), users.reload)}>
                  {roles.data?.map((r) => <option key={r.id} value={r.name}>{r.name}</option>)}</select>) : <span className="text-xs">{u.role}</span>}</td>
              <td className="td">{u.mfa_enabled ? <span className="text-emerald-300">✓</span> : <span className="text-slate-600">—</span>}</td>
              <td className="td text-xs text-slate-400">{ago(u.last_login_at)}</td>
              <td className="td">{!u.is_active ? <Status value="archived" /> : u.locked_until && new Date(u.locked_until) > new Date() ? <Status value="failing" /> : <Status value="healthy" />}</td>
              <td className="td space-x-1 whitespace-nowrap text-right">{can("users:write") && u.id !== me?.id && <>
                {u.locked_until && <button className="btn-ghost !py-1 text-xs" onClick={() => act.run(() => api(`/admin/users/${u.id}/unlock`, { method: "POST" }), users.reload)}>Unlock</button>}
                {u.mfa_enabled && <button className="btn-ghost !py-1 text-xs" onClick={() => act.run(() => api(`/admin/users/${u.id}/reset-mfa`, { method: "POST" }), users.reload)}>Reset MFA</button>}
                <button className="btn-ghost !py-1 text-xs" onClick={() => act.run(() => api(`/admin/users/${u.id}`, { method: "PATCH", body: { is_active: !u.is_active } }), users.reload)}>{u.is_active ? "Disable" : "Enable"}</button></>}</td>
            </tr>))}</tbody></table>
      </Card>
      <Card title="Roles" pad={false} actions={can("roles:write") && <button className="btn-ghost" onClick={() => setModal("role")}>Custom role</button>}>
        <table className="w-full"><tbody>{roles.data?.map((r) => (
          <tr key={r.id} className="tr"><td className="td w-56">{r.name}<div className="text-xs text-slate-500">{r.is_system ? "system" : "custom"} · {r.users} user(s)</div></td>
            <td className="td"><div className="flex flex-wrap gap-1">{r.permissions.map((p: string) => <span key={p} className="chip border-ink-600 text-slate-400">{p}</span>)}</div></td></tr>))}</tbody></table>
      </Card>
      <Modal open={modal === "user"} onClose={() => setModal(null)} title="Add user">
        <Field label="Full name"><input className="input" value={f.full_name} onChange={(e) => setF({ ...f, full_name: e.target.value })} /></Field>
        <Field label="Email"><input className="input" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></Field>
        <Field label="Role"><select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{roles.data?.map((r) => <option key={r.id}>{r.name}</option>)}</select></Field>
        <Field label="Initial password" hint="12+ chars, upper, lower, digit, symbol. Share it securely; ask the user to change it."><input className="input" type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></Field>
        <ErrorBox error={act.error} />
        <button className="btn-primary" onClick={() => act.run(() => api("/admin/users", { body: { email: f.email, full_name: f.full_name, role: f.role, password: f.password } }), () => { setModal(null); users.reload(); })}>Create</button>
      </Modal>
      <Modal open={modal === "role"} onClose={() => setModal(null)} title="Create custom role" wide>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Name (snake_case)"><input className="input mono" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Description"><input className="input" value={f.description} onChange={(e) => setF({ ...f, description: e.target.value })} /></Field>
        </div>
        <div className="grid grid-cols-2 gap-1">{perms.data?.map((p) => (
          <label key={p.code} className="flex items-center gap-2 text-xs"><input type="checkbox" checked={f.permissions.includes(p.code)} disabled={!me?.permissions.includes(p.code)}
            onChange={(e) => setF({ ...f, permissions: e.target.checked ? [...f.permissions, p.code] : f.permissions.filter((x) => x !== p.code) })} />
            <span className="mono">{p.code}</span><span className="text-slate-500">{p.description}</span></label>))}</div>
        <ErrorBox error={act.error} />
        <button className="btn-primary" onClick={() => act.run(() => api("/admin/roles", { body: { name: f.name, description: f.description, permissions: f.permissions } }), () => { setModal(null); roles.reload(); })}>Create role</button>
      </Modal>
    </>
  );
}

function Audit() {
  const [f, setF] = useState({ action: "", outcome: "", offset: 0 });
  const { data } = useApi<any>("/admin/audit", { ...f, limit: 100 });
  const [sel, setSel] = useState<any>(null);
  return (
    <>
      <Card><div className="flex gap-2">
        <input className="input max-w-xs" placeholder="Action prefix, e.g. alert. or auth." value={f.action} onChange={(e) => setF({ ...f, action: e.target.value, offset: 0 })} />
        <select className="input w-40" value={f.outcome} onChange={(e) => setF({ ...f, outcome: e.target.value, offset: 0 })}><option value="">Any outcome</option><option>success</option><option>denied</option><option>error</option></select>
      </div></Card>
      <Card pad={false} title="Audit log (append-only)">
        <table className="w-full"><thead><tr>{["Time", "Actor", "Action", "Resource", "Outcome", "IP"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data?.items.map((a: any) => (
            <tr key={a.id} className="tr cursor-pointer" onClick={() => setSel(a)}>
              <td className="td mono whitespace-nowrap text-xs">{dt(a.occurred_at)}</td><td className="td text-xs">{a.actor ?? "system"}</td>
              <td className="td mono text-xs">{a.action}</td><td className="td mono text-xs text-slate-500">{a.resource_type}{a.resource_id && ` ${a.resource_id.slice(0, 40)}`}</td>
              <td className="td"><span className={a.outcome === "success" ? "text-emerald-300" : "text-red-300"}>{a.outcome}</span></td><td className="td mono text-xs">{a.ip ?? "—"}</td>
            </tr>))}</tbody></table>
        {data && <Pager total={data.total} limit={100} offset={f.offset} onChange={(o) => setF({ ...f, offset: o })} />}
      </Card>
      <Modal open={!!sel} onClose={() => setSel(null)} title="Audit record" wide>{sel && <Json value={sel} />}</Modal>
    </>
  );
}

function DeadLetters() {
  const can = useAuth((s) => s.can);
  const [status, setStatus] = useState("pending");
  const { data, reload } = useApi<any>("/admin/dead-letters", { status });
  const act = useAction();
  return (
    <Card title="Dead-letter queue — failed or rejected messages are kept here, never silently dropped" pad={false}
      actions={<select className="input !w-auto !py-1 text-xs" value={status} onChange={(e) => setStatus(e.target.value)}>{["pending", "replayed", "dismissed", "all"].map((s) => <option key={s}>{s}</option>)}</select>}>
      <ErrorBox error={act.error} />
      {data?.items.length ? (
        <table className="w-full"><thead><tr>{["Failed", "Topic / handler", "Error", "Items", "Status", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data.items.map((d: any) => (
            <tr key={d.id} className="tr">
              <td className="td text-xs">{dt(d.failed_at)}<div className="text-slate-500">{d.attempts} attempt(s)</div></td>
              <td className="td mono text-xs">{d.topic}<div className="text-slate-500">{d.handler}</div></td>
              <td className="td max-w-md text-xs"><b className="text-red-300">{d.error_type}</b> <span className="text-slate-400">{d.error_message.slice(0, 200)}</span>
                <div className="mono mt-1 truncate text-[11px] text-slate-600">{d.preview}</div></td>
              <td className="td mono">{d.items}</td><td className="td"><Status value={d.status} /></td>
              <td className="td space-x-1 whitespace-nowrap text-right">{can("sources:write") && d.status === "pending" && <>
                {d.topic !== "ingest.rejected" && <button className="btn-ghost !py-1 text-xs" onClick={() => act.run(() => api(`/admin/dead-letters/${d.id}/replay`, { method: "POST" }), reload)}>Replay</button>}
                <button className="btn-ghost !py-1 text-xs" onClick={() => act.run(() => api(`/admin/dead-letters/${d.id}/dismiss`, { method: "POST" }), reload)}>Dismiss</button></>}</td>
            </tr>))}</tbody></table>
      ) : <Empty>Nothing here.</Empty>}
    </Card>
  );
}

function Health() {
  const can = useAuth((s) => s.can);
  const { data, reload } = useApi<any>("/admin/health", undefined, { interval: 15000 });
  const act = useAction();
  const [out, setOut] = useState<any>(null);
  if (!data) return null;
  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <Card title={`Platform status: ${data.status}`}>
        <div className="space-y-2">{Object.entries(data.components).map(([k, c]: any) => (
          <div key={k} className="flex items-center justify-between border-b border-ink-700/40 pb-2 text-sm">
            <span className="capitalize">{k}</span><span className="flex items-center gap-3 text-xs text-slate-500">{c.latency_ms !== undefined && `${c.latency_ms} ms`}{c.error}<Status value={c.status} /></span>
          </div>))}</div>
        <dl className="mt-4 grid grid-cols-2 gap-2 text-sm">
          <dt className="text-slate-500">Event bus</dt><dd>{data.bus}</dd>
          <dt className="text-slate-500">OpenSearch mirror</dt><dd>{data.opensearch_enabled ? "enabled" : "disabled (Postgres search)"}</dd>
          <dt className="text-slate-500">Pending dead letters</dt><dd>{data.dead_letters_pending}</dd>
          <dt className="text-slate-500">Models in production</dt><dd>{data.models_in_production}</dd>
          <dt className="text-slate-500">Sources</dt><dd>{Object.entries(data.sources).map(([k, v]) => `${v} ${k}`).join(", ") || "none"}</dd>
        </dl>
        {data.components.kafka?.consumer_lag && <><div className="label mt-4">Kafka consumer lag</div><Json value={data.components.kafka.consumer_lag} /></>}
      </Card>
      <Card title="Workers & maintenance">
        {Object.keys(data.workers).length ? Object.entries(data.workers).map(([k, w]: any) => (
          <div key={k} className="flex justify-between border-b border-ink-700/40 py-1 text-sm"><span>{k}</span><span className={w.last_heartbeat_s_ago > 60 ? "text-red-300" : "text-emerald-300"}>{w.last_heartbeat_s_ago}s ago</span></div>
        )) : <p className="text-sm text-slate-500">No stream workers reporting (inline bus mode runs stages inside the API).</p>}
        {can("org:admin") && <div className="mt-4 flex flex-wrap gap-2">
          {["source_health", "intel_expire", "intel_sync", "baselines", "monitoring", "emails", "retention"].map((j) => (
            <button key={j} className="btn-ghost !py-1 text-xs" disabled={act.busy} onClick={() => act.run(() => api(`/admin/maintenance/${j}`, { method: "POST" }), (r) => { setOut({ job: j, ...r }); reload(); })}>{label(j)}</button>))}
        </div>}
        <ErrorBox error={act.error} />
        {out && <div className="mt-3"><Json value={out} /></div>}
      </Card>
    </div>
  );
}

function Policies() {
  const { data, reload } = useApi<any>("/notifications/policies");
  const roles = useApi<any[]>("/admin/roles");
  const act = useAction();
  const [rows, setRows] = useState<any[] | null>(null);
  const list = rows ?? data?.policies ?? [];
  const upd = (i: number, k: string, v: any) => setRows(list.map((r: any, j: number) => (j === i ? { ...r, [k]: v } : r)));
  if (!data) return null;
  return (
    <Card title="Notification policies" actions={<>
      <button className="btn-ghost" onClick={() => setRows([...list, { kind: data.kinds[0], min_severity: "high", roles: ["security_admin"], channels: ["in_app"] }])}>Add</button>
      <button className="btn-primary" disabled={!rows} onClick={() => act.run(() => api("/notifications/policies", { method: "PUT", body: rows }), () => { setRows(null); reload(); })}>Save</button></>}>
      {!data.email_configured && <p className="mb-3 text-xs text-amber-300">SMTP is not configured (SENTINELX_SMTP_HOST); email notifications are recorded as skipped.</p>}
      <ErrorBox error={act.error} />
      <table className="w-full"><thead><tr>{["Event", "Min severity", "Roles", "Channels", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{list.map((p: any, i: number) => (
          <tr key={i} className="tr">
            <td className="td"><select className="input !py-1 text-xs" value={p.kind} onChange={(e) => upd(i, "kind", e.target.value)}>{data.kinds.map((k: string) => <option key={k}>{k}</option>)}</select></td>
            <td className="td"><select className="input !py-1 text-xs" value={p.min_severity} onChange={(e) => upd(i, "min_severity", e.target.value)}>{data.severities.map((s: string) => <option key={s}>{s}</option>)}</select></td>
            <td className="td"><div className="flex flex-wrap gap-1">{roles.data?.map((r) => (
              <label key={r.id} className="flex items-center gap-1 text-[11px]"><input type="checkbox" checked={p.roles.includes(r.name)} onChange={(e) => upd(i, "roles", e.target.checked ? [...p.roles, r.name] : p.roles.filter((x: string) => x !== r.name))} />{r.name}</label>))}</div></td>
            <td className="td">{["in_app", "email"].map((c) => (
              <label key={c} className="mr-2 text-xs"><input type="checkbox" checked={p.channels.includes(c)} onChange={(e) => upd(i, "channels", e.target.checked ? [...p.channels, c] : p.channels.filter((x: string) => x !== c))} /> {c}</label>))}</td>
            <td className="td"><button className="text-xs text-red-400" onClick={() => setRows(list.filter((_: any, j: number) => j !== i))}>Remove</button></td>
          </tr>))}</tbody></table>
    </Card>
  );
}

function Org() {
  const { data, reload } = useApi<any>("/admin/organization");
  const act = useAction();
  const [hook, setHook] = useState<string | null>(null);
  if (!data) return null;
  return (
    <Card title={`${data.name} (${data.slug})`}>
      <Field label="Response automation webhook (your own systems only)" hint="Approved response-action requests are POSTed here as JSON so your own automation can act on them.">
        <div className="flex gap-2"><input className="input mono" value={hook ?? data.response_webhook_url ?? ""} onChange={(e) => setHook(e.target.value)} placeholder="https://automation.internal.example.com/sentinelx" />
          <button className="btn-primary" disabled={hook === null} onClick={() => act.run(() => api("/admin/organization", { method: "PATCH", body: { response_webhook_url: hook } }), () => { setHook(null); reload(); })}>Save</button></div>
      </Field>
      <ErrorBox error={act.error} />
      <div className="label mt-4">Data retention (set by deployment configuration)</div>
      <Json value={data.retention_days} />
    </Card>
  );
}
