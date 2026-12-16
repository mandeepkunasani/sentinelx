import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api";
import { useLive } from "./store";

/** Fetch on mount / when deps change; `live` refetches when realtime events arrive. */
export function useApi<T = any>(path: string | null, params?: Record<string, unknown>, opts: { live?: boolean; interval?: number } = {}) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const key = JSON.stringify([path, params]);
  const tick = useLive((s) => (opts.live ? s.tick : 0));
  const seq = useRef(0);

  const load = useCallback(async () => {
    if (!path) return;
    const n = ++seq.current;
    setLoading(true);
    try {
      const d = await api<T>(path, { params });
      if (n === seq.current) { setData(d); setError(null); }
    } catch (e: any) {
      if (n === seq.current) setError(e.message ?? String(e));
    } finally {
      if (n === seq.current) setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  useEffect(() => { load(); }, [load, tick]);
  useEffect(() => {
    if (!opts.interval) return;
    const t = setInterval(load, opts.interval);
    return () => clearInterval(t);
  }, [load, opts.interval]);
  return { data, error, loading, reload: load, setData };
}

/** Wrap a mutating call with busy/error state + success callback. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(async <T,>(fn: () => Promise<T>, onOk?: (r: T) => void) => {
    setBusy(true);
    setError(null);
    try {
      const r = await fn();
      onOk?.(r);
      return r;
    } catch (e: any) {
      setError(e.message ?? String(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run, setError };
}
