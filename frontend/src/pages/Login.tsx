import { ShieldCheck } from "lucide-react";
import { FormEvent, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { ErrorBox, Field } from "../components/ui";
import { api } from "../lib/api";
import { connectLive } from "../lib/socket";
import { useAuth } from "../lib/store";

export default function Login() {
  const { org, setOrg, setTokens, setMe } = useAuth();
  const nav = useNavigate();
  const loc = useLocation() as { state?: { from?: string } };
  const [mode, setMode] = useState<"login" | "register">("login");
  const [f, setF] = useState({ organization: org, email: "", password: "", code: "", orgName: "", fullName: "" });
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });

  const finish = async (tokens: { access_token: string; refresh_token: string }) => {
    setTokens(tokens.access_token, tokens.refresh_token);
    setOrg(f.organization);
    setMe(await api("/auth/me"));
    connectLive();
    nav(loc.state?.from ?? "/", { replace: true });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mfaToken) {
        await finish(await api("/auth/mfa/verify", { body: { mfa_token: mfaToken, code: f.code } }));
      } else if (mode === "register") {
        await api("/auth/register", { body: { organization_name: f.orgName, organization_slug: f.organization,
          email: f.email, full_name: f.fullName, password: f.password } });
        setMode("login");
        const r = await api("/auth/login", { body: { organization: f.organization, email: f.email, password: f.password } });
        await finish(r);
      } else {
        const r = await api("/auth/login", { body: { organization: f.organization, email: f.email, password: f.password } });
        if (r.mfa_required) setMfaToken(r.mfa_token);
        else await finish(r);
      }
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-full items-center justify-center bg-[radial-gradient(ellipse_at_top,rgba(34,211,238,0.08),transparent_60%)] p-6">
      <form onSubmit={submit} className="card w-full max-w-sm space-y-4 p-7">
        <div className="flex items-center gap-3 pb-2">
          <ShieldCheck className="h-8 w-8 text-accent" />
          <div>
            <div className="text-lg font-bold tracking-[0.2em] text-slate-100">SENTINELX</div>
            <div className="text-xs text-slate-500">{mfaToken ? "Two-factor verification" : mode === "login" ? "Sign in to your SOC" : "Create an organization"}</div>
          </div>
        </div>
        {mfaToken ? (
          <Field label="6-digit code from your authenticator app">
            <input className="input mono tracking-[0.4em]" autoFocus inputMode="numeric" maxLength={6} value={f.code} onChange={set("code")} />
          </Field>
        ) : (
          <>
            {mode === "register" && (
              <>
                <Field label="Organization name"><input className="input" required value={f.orgName} onChange={set("orgName")} /></Field>
                <Field label="Your full name"><input className="input" required value={f.fullName} onChange={set("fullName")} /></Field>
              </>
            )}
            <Field label="Organization ID" hint={mode === "register" ? "lowercase letters, digits and dashes" : undefined}>
              <input className="input" required pattern="[a-z0-9\-]{2,64}" value={f.organization} onChange={set("organization")} placeholder="acme-soc" />
            </Field>
            <Field label="Email"><input className="input" type="email" required autoComplete="username" value={f.email} onChange={set("email")} /></Field>
            <Field label="Password" hint={mode === "register" ? "12+ chars with upper, lower, digit and symbol" : undefined}>
              <input className="input" type="password" required autoComplete={mode === "login" ? "current-password" : "new-password"} value={f.password} onChange={set("password")} />
            </Field>
          </>
        )}
        <ErrorBox error={error} />
        <button className="btn-primary w-full py-2" disabled={busy}>{busy ? "Please wait…" : mfaToken ? "Verify" : mode === "login" ? "Sign in" : "Create organization"}</button>
        {!mfaToken && (
          <button type="button" className="w-full text-center text-xs text-slate-500 hover:text-slate-300" onClick={() => setMode(mode === "login" ? "register" : "login")}>
            {mode === "login" ? "New deployment? Create an organization" : "Have an account? Sign in"}
          </button>
        )}
        <p className="border-t border-ink-700 pt-3 text-[11px] leading-relaxed text-slate-600">
          Authorized use only. Monitor only systems your organization owns or is permitted to monitor. All actions are audited.
        </p>
      </form>
    </div>
  );
}
