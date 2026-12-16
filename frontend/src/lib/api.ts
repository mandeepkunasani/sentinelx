// Thin fetch wrapper: bearer token, transparent refresh-token rotation, uniform errors.
import { useAuth } from "./store";

export class ApiError extends Error {
  constructor(public status: number, message: string, public details?: unknown) {
    super(message);
  }
}

let refreshing: Promise<boolean> | null = null;

async function refresh(): Promise<boolean> {
  const { refreshToken, setTokens, logout } = useAuth.getState();
  if (!refreshToken) return false;
  const r = await fetch("/api/v1/auth/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
  if (!r.ok) {
    logout();
    return false;
  }
  const j = await r.json();
  setTokens(j.access_token, j.refresh_token);
  return true;
}

type Opts = { method?: string; body?: unknown; params?: Record<string, unknown>; raw?: boolean; form?: FormData };

export async function api<T = any>(path: string, opts: Opts = {}, retry = true): Promise<T> {
  const url = new URL(path.startsWith("/api") ? path : `/api/v1${path}`, window.location.origin);
  for (const [k, v] of Object.entries(opts.params ?? {})) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => url.searchParams.append(k, String(x)));
    else url.searchParams.set(k, String(v));
  }
  const token = useAuth.getState().accessToken;
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(url, {
    method: opts.method ?? (opts.body !== undefined || opts.form ? "POST" : "GET"),
    headers,
    body: opts.form ?? (opts.body !== undefined ? JSON.stringify(opts.body) : undefined),
  });
  if (res.status === 401 && retry && !path.includes("/auth/")) {
    refreshing ??= refresh().finally(() => (refreshing = null));
    if (await refreshing) return api<T>(path, opts, false);
  }
  if (!res.ok) {
    let msg = res.statusText;
    let details: unknown;
    try {
      const j = await res.json();
      msg = j?.error?.message ?? msg;
      details = j?.error?.details;
      if (Array.isArray(details) && details.length) msg += `: ${(details as any[]).map((d) => `${(d.loc ?? []).slice(1).join(".")} ${d.msg}`).join("; ")}`;
    } catch { /* not JSON */ }
    throw new ApiError(res.status, msg, details);
  }
  if (opts.raw) return (await res.text()) as T;
  if (res.status === 204) return undefined as T;
  return res.json();
}

export async function download(path: string, params: Record<string, unknown>, filename: string) {
  const text = await api<string>(path, { params, raw: true });
  const blob = new Blob([text], { type: filename.endsWith(".csv") ? "text/csv" : "text/markdown" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}
