import { AlertOctagon, Clock, Database, Gauge, Radio, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Kpi, Risk, Severity, Spinner, Status, tooltipStyle } from "../components/ui";
import { ago, CAT_COLORS, label, num, pct, RANGES, rangeParams, SEV_COLOR, SEVERITIES, tickTime } from "../lib/format";
import { useApi } from "../lib/hooks";

const axis = { stroke: "#475569", fontSize: 11, tickLine: false, axisLine: false } as const;

export default function Dashboard() {
  const [range, setRange] = useState("24h");
  const params = useMemo(() => rangeParams(range), [range]);
  const ov = useApi<any>("/analytics/overview", params, { live: true, interval: 15000 });
  const ts = useApi<any>("/analytics/timeseries", params, { live: true, interval: 30000 });
  const net = useApi<any>("/analytics/network", params);
  const recent = useApi<any>("/alerts", { limit: 8, status: ["new", "acknowledged", "investigating", "escalated"], sort: "-risk_score" }, { live: true });
  const o = ov.data;
  const categories = useMemo(() => Array.from(new Set((ts.data?.events ?? []).flatMap((r: any) => Object.keys(r).filter((k) => k !== "t")))) as string[], [ts.data]);
  const synthetic = o ? (o.events_by_origin.synthetic ?? 0) + (o.events_by_origin.dataset ?? 0) : 0;

  return (
    <div className="space-y-5">
      <PageHeader title="Security overview" sub="All figures computed from stored events, alerts and incidents."
        actions={Object.keys(RANGES).map((r) => (
          <button key={r} onClick={() => setRange(r)} className={r === range ? "btn-primary" : "btn-ghost"}>{r}</button>
        ))} />
      <ErrorBox error={ov.error} />
      {o && synthetic > 0 && (
        <div className="rounded-lg border border-fuchsia-500/30 bg-fuchsia-500/10 px-4 py-2 text-sm text-fuchsia-200">
          {num(synthetic)} of {num(o.total_events)} events in this range are labelled synthetic or dataset traffic (demo / evaluation data), not live ingestion.
        </div>
      )}
      {!o ? <Spinner /> : (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
          <Kpi label="Security events" value={num(o.total_events)} sub={`in last ${range}`} icon={<Database className="h-4 w-4" />} />
          <Kpi label="Events / min" value={num(o.events_per_minute, 1)} sub="ingested, last 5 min" icon={<Radio className="h-4 w-4" />} />
          <Kpi label="Critical alerts open" value={o.critical_alerts_open} tone={o.critical_alerts_open ? SEV_COLOR.critical : undefined} icon={<AlertOctagon className="h-4 w-4" />} />
          <Kpi label="High alerts open" value={o.high_alerts_open} tone={o.high_alerts_open ? SEV_COLOR.high : undefined} />
          <Kpi label="Open incidents" value={o.open_incidents} sub={`${o.resolved_incidents} closed in range`} icon={<ShieldAlert className="h-4 w-4" />} />
          <Kpi label="False-positive rate" value={pct(o.false_positive_rate.value)} sub={`${o.false_positive_rate.reviewed_alerts} reviewed alerts`} />
          <Kpi label="Detection (offline eval)" value={o.detection_accuracy.length ? `F1 ${o.detection_accuracy[0].f1?.toFixed(3)}` : "—"}
            sub={o.detection_accuracy.length ? `${o.detection_accuracy[0].model} v${o.detection_accuracy[0].version} · held-out test` : "no production model"} />
          <Kpi label="Active sources" value={o.active_sources} sub={Object.entries(o.sources).map(([k, v]) => `${v} ${k}`).join(" · ") || "none configured"} />
          <Kpi label="Processing latency" value={o.processing_latency_ms.p50 !== null ? `${num(o.processing_latency_ms.p50, 0)} ms` : "—"}
            sub={o.processing_latency_ms.p95 !== null ? `p95 ${num(o.processing_latency_ms.p95, 0)} ms · received→stored` : "no events in last hour"} icon={<Clock className="h-4 w-4" />} />
          <Kpi label="Mean time to resolve" value={o.mean_time_to_resolve_minutes ? `${num(o.mean_time_to_resolve_minutes, 1)} min` : "—"} sub="alerts created in range" icon={<Gauge className="h-4 w-4" />} />
        </div>
      )}

      <div className="grid gap-5 xl:grid-cols-3">
        <Card title="Events over time" className="xl:col-span-2">
          <div className="h-64">
            {ts.data?.events.length ? (
              <ResponsiveContainer>
                <AreaChart data={ts.data.events}>
                  <CartesianGrid stroke="#1d2a3d" vertical={false} />
                  <XAxis dataKey="t" {...axis} tickFormatter={(v) => tickTime(v, ts.data.bucket)} minTickGap={30} />
                  <YAxis {...axis} width={40} />
                  <Tooltip {...tooltipStyle} labelFormatter={(v) => new Date(v).toLocaleString()} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  {categories.map((c, i) => (
                    <Area key={c} dataKey={c} stackId="1" stroke={CAT_COLORS[i % CAT_COLORS.length]} fill={CAT_COLORS[i % CAT_COLORS.length]} fillOpacity={0.25} name={label(c)} />
                  ))}
                </AreaChart>
              </ResponsiveContainer>
            ) : <Empty>No events in this range. Configure a source under Administration → Sources.</Empty>}
          </div>
        </Card>
        <Card title="Alerts by severity">
          <div className="h-64">
            {o && Object.keys(o.alerts_by_severity).length ? (
              <ResponsiveContainer>
                <BarChart data={SEVERITIES.map((s) => ({ s, n: o.alerts_by_severity[s] ?? 0 }))} layout="vertical">
                  <XAxis type="number" {...axis} allowDecimals={false} />
                  <YAxis type="category" dataKey="s" {...axis} width={90} tickFormatter={label} />
                  <Tooltip {...tooltipStyle} cursor={{ fill: "#141d2c" }} />
                  <Bar dataKey="n" name="Alerts" radius={[0, 4, 4, 0]}>
                    {SEVERITIES.map((s) => <Cell key={s} fill={SEV_COLOR[s]} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : <Empty>No alerts in this range.</Empty>}
          </div>
        </Card>
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Card title="Authentication activity">
          <div className="h-56">
            {ts.data?.authentication.length ? (
              <ResponsiveContainer>
                <LineChart data={ts.data.authentication}>
                  <CartesianGrid stroke="#1d2a3d" vertical={false} />
                  <XAxis dataKey="t" {...axis} tickFormatter={(v) => tickTime(v, ts.data.bucket)} minTickGap={30} />
                  <YAxis {...axis} width={36} />
                  <Tooltip {...tooltipStyle} labelFormatter={(v) => new Date(v).toLocaleString()} />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Line dataKey="login_success" name="Success" stroke="#34d399" dot={false} strokeWidth={2} />
                  <Line dataKey="login_failed" name="Failed" stroke="#f87171" dot={false} strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            ) : <Empty>No authentication events.</Empty>}
          </div>
        </Card>
        <Card title="Threat categories">
          <div className="h-56">
            {ts.data?.threat_categories.length ? (
              <ResponsiveContainer>
                <BarChart data={ts.data.threat_categories}>
                  <XAxis dataKey="category" {...axis} tickFormatter={label} interval={0} angle={-25} textAnchor="end" height={60} />
                  <YAxis {...axis} width={30} allowDecimals={false} />
                  <Tooltip {...tooltipStyle} cursor={{ fill: "#141d2c" }} labelFormatter={label} />
                  <Bar dataKey="count" name="Alerts" fill="#a78bfa" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : <Empty>No alerts yet.</Empty>}
          </div>
        </Card>
        <Card title="Network activity">
          <div className="h-56">
            {net.data?.timeline.length ? (
              <ResponsiveContainer>
                <AreaChart data={net.data.timeline}>
                  <CartesianGrid stroke="#1d2a3d" vertical={false} />
                  <XAxis dataKey="t" {...axis} tickFormatter={(v) => tickTime(v, net.data.bucket)} minTickGap={30} />
                  <YAxis {...axis} width={36} />
                  <Tooltip {...tooltipStyle} labelFormatter={(v) => new Date(v).toLocaleString()} />
                  <Area dataKey="connections" name="Connections" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.2} />
                  <Area dataKey="failed" name="Failed" stroke="#f97316" fill="#f97316" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            ) : <Empty>No network telemetry.</Empty>}
          </div>
        </Card>
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Card title="Highest-risk open alerts" className="xl:col-span-2" pad={false} actions={<Link to="/alerts" className="text-xs text-accent">All alerts →</Link>}>
          {recent.data?.items.length ? (
            <table className="w-full">
              <tbody>
                {recent.data.items.map((a: any) => (
                  <tr key={a.id} className="tr">
                    <td className="td w-24"><Severity value={a.severity} /></td>
                    <td className="td"><Link to={`/alerts/${a.id}`} className="text-slate-200 hover:text-accent">{a.title}</Link>
                      <div className="mono text-xs text-slate-500">ALR-{a.short_id} · {a.entity_type}={a.entity_value}</div></td>
                    <td className="td w-28"><Risk value={a.risk_score} /></td>
                    <td className="td w-28"><Status value={a.status} /></td>
                    <td className="td w-24 text-xs text-slate-500">{ago(a.last_seen_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : <Empty>No open alerts. 🎉</Empty>}
        </Card>
        <Card title="Incident trend">
          <div className="h-56">
            {ts.data?.incidents.length ? (
              <ResponsiveContainer>
                <BarChart data={ts.data.incidents}>
                  <XAxis dataKey="t" {...axis} tickFormatter={(v) => tickTime(v, ts.data.bucket)} />
                  <YAxis {...axis} width={30} allowDecimals={false} />
                  <Tooltip {...tooltipStyle} cursor={{ fill: "#141d2c" }} labelFormatter={(v) => new Date(v).toLocaleString()} />
                  <Bar dataKey="count" name="Incidents opened" fill="#f472b6" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : <Empty>No incidents opened in range.</Empty>}
          </div>
        </Card>
      </div>

      {o?.detection_accuracy.length > 0 && (
        <Card title="Detection model performance (offline held-out evaluation — not live accuracy)" pad={false}>
          <table className="w-full">
            <thead><tr>{["Model", "Precision", "Recall", "F1", "False-positive rate"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>
              {o.detection_accuracy.map((m: any) => (
                <tr key={m.model} className="tr">
                  <td className="td">{m.model} <span className="text-slate-500">v{m.version}</span></td>
                  <td className="td mono">{m.precision?.toFixed(3)}</td><td className="td mono">{m.recall?.toFixed(3)}</td>
                  <td className="td mono">{m.f1?.toFixed(3)}</td><td className="td mono">{pct(m.false_positive_rate, 2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </div>
  );
}
