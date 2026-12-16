import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Severity, tooltipStyle } from "../components/ui";
import { ago, bytes, CAT_COLORS, num, pct, RANGES, rangeParams, tickTime } from "../lib/format";
import { useApi } from "../lib/hooks";

const axis = { stroke: "#475569", fontSize: 11, tickLine: false, axisLine: false } as const;

function Endpoints({ title, rows }: { title: string; rows: any[] }) {
  return (
    <Card title={title} pad={false}>
      {rows.length ? (
        <table className="w-full"><thead><tr>{["IP", "Connections", "Bytes", "Failed"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{rows.map((r) => (
            <tr key={r.ip} className="tr"><td className="td mono text-xs">{r.ip}</td><td className="td mono">{num(r.connections)}</td>
              <td className="td mono text-xs">{bytes(r.bytes)}</td><td className="td mono text-xs">{r.failed ? <span className="text-orange-300">{num(r.failed)}</span> : 0}</td></tr>))}
          </tbody></table>) : <Empty>No data.</Empty>}
    </Card>
  );
}

export default function NetworkPage() {
  const [range, setRange] = useState("24h");
  const params = useMemo(() => rangeParams(range), [range]);
  const { data: d, error } = useApi<any>("/analytics/network", params, { live: true });
  const live = useApi<any>("/analytics/live", undefined, { interval: 10000 });

  return (
    <div className="space-y-5">
      <PageHeader title="Network analytics" sub="Connection metadata only (Zeek / Suricata / NetFlow / firewall). No packet payloads are captured."
        actions={Object.keys(RANGES).map((r) => <button key={r} onClick={() => setRange(r)} className={r === range ? "btn-primary" : "btn-ghost"}>{r}</button>)} />
      <ErrorBox error={error} />
      <div className="grid gap-5 xl:grid-cols-3">
        <Card title="Traffic timeline" className="xl:col-span-2">
          <div className="h-64">
            {d?.timeline.length ? (
              <ResponsiveContainer>
                <AreaChart data={d.timeline}>
                  <CartesianGrid stroke="#1d2a3d" vertical={false} />
                  <XAxis dataKey="t" {...axis} tickFormatter={(v) => tickTime(v, d.bucket)} minTickGap={30} />
                  <YAxis yAxisId="c" {...axis} width={40} /><YAxis yAxisId="b" orientation="right" {...axis} width={60} tickFormatter={(v) => bytes(v)} />
                  <Tooltip {...tooltipStyle} labelFormatter={(v) => new Date(v).toLocaleString()} formatter={(v: any, n: any) => (n === "Bytes" ? bytes(v) : num(v))} />
                  <Area yAxisId="c" dataKey="connections" name="Connections" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.15} />
                  <Area yAxisId="c" dataKey="failed" name="Failed" stroke="#f97316" fill="#f97316" fillOpacity={0.15} />
                  <Area yAxisId="b" dataKey="bytes" name="Bytes" stroke="#a78bfa" fill="none" strokeDasharray="4 3" />
                </AreaChart>
              </ResponsiveContainer>
            ) : <Empty>No network telemetry in range.</Empty>}
          </div>
        </Card>
        <Card title="Protocol distribution">
          <div className="h-64">
            {d?.protocols.length ? (
              <ResponsiveContainer>
                <PieChart>
                  <Pie data={d.protocols} dataKey="count" nameKey="protocol" innerRadius={55} outerRadius={90} paddingAngle={2}>
                    {d.protocols.map((_: any, i: number) => <Cell key={i} fill={CAT_COLORS[i % CAT_COLORS.length]} />)}
                  </Pie>
                  <Tooltip {...tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
            ) : <Empty>No data.</Empty>}
          </div>
          <div className="flex flex-wrap gap-2 text-xs">{d?.protocols.map((p: any, i: number) => <span key={p.protocol} className="flex items-center gap-1 text-slate-400"><span className="h-2 w-2 rounded-full" style={{ background: CAT_COLORS[i % CAT_COLORS.length] }} />{p.protocol} {num(p.count)}</span>)}</div>
        </Card>
      </div>
      <Card title="Unusual connection behavior (high port fan-out or failure ratio)" pad={false}>
        {d?.unusual_sources.length ? (
          <table className="w-full"><thead><tr>{["Source", "Connections", "Distinct ports", "Distinct hosts", "Failure ratio", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{d.unusual_sources.map((u: any) => (
              <tr key={u.ip} className="tr"><td className="td mono">{u.ip}</td><td className="td mono">{num(u.connections)}</td><td className="td mono text-orange-300">{u.distinct_ports}</td>
                <td className="td mono">{u.distinct_hosts}</td><td className="td mono">{pct(u.fail_ratio)}</td>
                <td className="td text-right"><Link className="text-xs text-accent" to={`/alerts?q=${u.ip}`}>Alerts →</Link></td></tr>))}
            </tbody></table>) : <Empty>Nothing unusual in this range.</Empty>}
      </Card>
      <div className="grid gap-5 xl:grid-cols-3">
        <Endpoints title="Top sources" rows={d?.top_sources ?? []} />
        <Endpoints title="Top destinations" rows={d?.top_destinations ?? []} />
        <Card title="Top destination ports">
          <div className="h-72">
            {d?.top_ports.length ? (
              <ResponsiveContainer>
                <BarChart data={d.top_ports} layout="vertical"><XAxis type="number" {...axis} /><YAxis type="category" dataKey="port" {...axis} width={50} />
                  <Tooltip {...tooltipStyle} cursor={{ fill: "#141d2c" }} /><Bar dataKey="count" fill="#34d399" radius={[0, 4, 4, 0]} /></BarChart>
              </ResponsiveContainer>) : <Empty>No data.</Empty>}
          </div>
        </Card>
      </div>
      <div className="grid gap-5 xl:grid-cols-2">
        <Card title="Live connections per minute (last 30 min)">
          <div className="h-48">
            <ResponsiveContainer>
              <BarChart data={live.data?.minutes ?? []}><XAxis dataKey="t" {...axis} tickFormatter={(v) => v.slice(11)} minTickGap={20} /><YAxis {...axis} width={40} />
                <Tooltip {...tooltipStyle} cursor={{ fill: "#141d2c" }} /><Bar dataKey="connections" fill="#22d3ee" radius={[3, 3, 0, 0]} /></BarChart>
            </ResponsiveContainer>
          </div>
        </Card>
        <Card title="Network alerts" pad={false}>
          {d?.network_alerts.length ? d.network_alerts.map((a: any) => (
            <Link key={a.id} to={`/alerts/${a.id}`} className="flex items-center gap-3 border-t border-ink-700/40 px-4 py-2 text-sm hover:bg-ink-800">
              <Severity value={a.severity} /><span className="flex-1 truncate text-slate-300">{a.title}</span><span className="text-xs text-slate-500">{ago(a.created_at)}</span>
            </Link>)) : <Empty>No network alerts in range.</Empty>}
          <p className="border-t border-ink-700/40 px-4 py-2 text-[11px] text-slate-600">Geo enrichment: {d?.geo_enrichment}</p>
        </Card>
      </div>
    </div>
  );
}
