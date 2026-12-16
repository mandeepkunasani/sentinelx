import { useState } from "react";
import { PageHeader } from "../components/Layout";
import { Card, ErrorBox, Field, Status } from "../components/ui";
import { api } from "../lib/api";
import { ago, dt } from "../lib/format";
import { useAction, useApi } from "../lib/hooks";
import { useAuth } from "../lib/store";

export default function Account() {
  const { me, setMe } = useAuth();
  const sessions = useApi<any[]>("/auth/sessions");
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [pw, setPw] = useState({ current_password: "", new_password: "" });
  const a = useAction();

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <PageHeader title="Account" sub={`${me?.email} · ${me?.role.replace(/_/g, " ")}`} />
      <Card title="Multi-factor authentication">
        {me?.mfa_enabled ? (
          <p className="text-sm text-emerald-300">TOTP MFA is enabled on this account.</p>
        ) : setup ? (
          <div className="space-y-3 text-sm">
            <p className="text-slate-400">Add this secret to an authenticator app (Google Authenticator, 1Password, Aegis…), then enter the current code.</p>
            <div className="mono break-all rounded-lg border border-ink-600 bg-ink-950 p-3 text-accent">{setup.secret}</div>
            <div className="mono break-all text-[11px] text-slate-500">{setup.otpauth_uri}</div>
            <div className="flex gap-2">
              <input className="input mono w-40 tracking-widest" maxLength={6} placeholder="123456" value={code} onChange={(e) => setCode(e.target.value)} />
              <button className="btn-primary" disabled={a.busy} onClick={() => a.run(() => api("/auth/mfa/enable", { body: { code } }), async () => setMe(await api("/auth/me")))}>Enable MFA</button>
            </div>
          </div>
        ) : (
          <button className="btn-primary" onClick={() => a.run(() => api("/auth/mfa/setup", { method: "POST" }), setSetup)}>Set up MFA</button>
        )}
      </Card>
      <Card title="Change password">
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Current"><input type="password" className="input" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} /></Field>
          <Field label="New (12+ chars, mixed)"><input type="password" className="input" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} /></Field>
          <div className="flex items-end"><button className="btn-primary" disabled={a.busy} onClick={() => a.run(() => api("/auth/password", { body: pw }), () => { setPw({ current_password: "", new_password: "" }); sessions.reload(); })}>Update</button></div>
        </div>
        <p className="mt-2 text-xs text-slate-500">Changing your password signs out every other session.</p>
      </Card>
      <ErrorBox error={a.error} />
      <Card title="Login history & sessions" pad={false}>
        <table className="w-full">
          <thead><tr><th className="th">Signed in</th><th className="th">IP</th><th className="th">Client</th><th className="th">MFA</th><th className="th">State</th><th className="th" /></tr></thead>
          <tbody>
            {sessions.data?.map((s) => (
              <tr key={s.id} className="tr">
                <td className="td">{dt(s.created_at)}<div className="text-xs text-slate-500">used {ago(s.last_used_at)}</div></td>
                <td className="td mono">{s.ip_address ?? "—"}</td>
                <td className="td max-w-xs truncate text-xs text-slate-400">{s.user_agent}</td>
                <td className="td">{s.mfa_verified ? "✓" : "—"}</td>
                <td className="td">{s.current ? <Status value="production" /> : s.revoked_at ? <span className="text-xs text-slate-500">{s.revoked_reason}</span> : <Status value="healthy" />}</td>
                <td className="td text-right">{!s.revoked_at && !s.current && (
                  <button className="btn-ghost" onClick={() => a.run(() => api(`/auth/sessions/${s.id}`, { method: "DELETE" }), sessions.reload)}>Revoke</button>)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  );
}
