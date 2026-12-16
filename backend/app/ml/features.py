"""Feature engineering shared by training, inference and drift monitoring.

One function (`build_frame`) turns raw flow dicts into the model matrix, so the features a model
sees in production are computed exactly as they were in training. Identifiers (IPs, timestamps,
host names) are never features: they would let a model memorize hosts instead of behavior and
leak across the train/test split.
"""
from collections import defaultdict, deque

import numpy as np
import pandas as pd

NUMERIC = ["duration", "bytes_out", "bytes_in", "packets_out", "packets_in", "log_bytes_out", "log_bytes_in",
           "bytes_per_packet_out", "in_out_ratio", "conn_count_60s", "distinct_dst_ports_60s",
           "distinct_dst_hosts_60s", "fail_ratio_60s"]
CATEGORICAL = ["transport", "conn_state_class", "port_class"]
FEATURES = NUMERIC + CATEGORICAL

FAILED_STATES = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}
PORTS = {22: "ssh", 23: "telnet", 80: "http", 8080: "http", 443: "https", 8443: "https", 3389: "rdp",
         445: "smb", 139: "smb", 53: "dns", 3306: "db", 5432: "db", 1433: "db", 6379: "db", 25: "mail",
         587: "mail", 21: "ftp"}


def conn_state_class(s) -> str:
    if s is None or (isinstance(s, float) and np.isnan(s)):
        return "unknown"
    s = str(s).upper()
    if s in ("SF", "S1", "S2", "S3", "ESTABLISHED", "CLOSED", "FIN", "CON"):
        return "established"
    if s in ("REJ", "RST", "RSTR", "RSTRH"):
        return "rejected"
    if s in ("S0", "SH", "SHR", "INT", "REQ", "NEW"):
        return "no_reply"
    if s.startswith("RSTO"):
        return "reset"
    return "other"


def port_class(p) -> str:
    try:
        p = int(p)
    except (TypeError, ValueError):
        return "unknown"
    if p in PORTS:
        return PORTS[p]
    return "other_low" if p < 1024 else "high"


def build_frame(rows: list[dict] | pd.DataFrame) -> pd.DataFrame:
    """Raw flow fields (+ optional window aggregates) -> model features. Missing -> NaN (imputed later)."""
    df = rows.copy() if isinstance(rows, pd.DataFrame) else pd.DataFrame(rows)
    for c in ["duration", "duration_seconds", "bytes_out", "bytes_in", "packets_out", "packets_in", "dst_port",
              "transport", "conn_state", "conn_count_60s", "distinct_dst_ports_60s", "distinct_dst_hosts_60s",
              "fail_ratio_60s"]:
        if c not in df:
            df[c] = np.nan
    out = pd.DataFrame(index=df.index)
    dur = pd.to_numeric(df["duration"], errors="coerce")
    out["duration"] = dur.fillna(pd.to_numeric(df["duration_seconds"], errors="coerce"))
    for c in ["bytes_out", "bytes_in", "packets_out", "packets_in", "conn_count_60s", "distinct_dst_ports_60s",
              "distinct_dst_hosts_60s", "fail_ratio_60s"]:
        out[c] = pd.to_numeric(df[c], errors="coerce").clip(lower=0)
    out["log_bytes_out"] = np.log1p(out["bytes_out"])
    out["log_bytes_in"] = np.log1p(out["bytes_in"])
    out["bytes_per_packet_out"] = out["bytes_out"] / out["packets_out"].replace(0, np.nan)
    out["in_out_ratio"] = np.log1p(out["bytes_in"]) - np.log1p(out["bytes_out"])
    out["transport"] = df["transport"].astype("string").str.lower().fillna("unknown").where(
        df["transport"].astype("string").str.lower().isin(["tcp", "udp", "icmp"]), "other")
    out["conn_state_class"] = df["conn_state"].map(conn_state_class)
    out["port_class"] = df["dst_port"].map(port_class)
    return out[FEATURES]


class WindowAggregator:
    """In-memory twin of detection.network_aggregates (Redis) for offline datasets.
    Same 60 s window, same members, same failure definition -> identical features."""

    def __init__(self, window: float = 60.0):
        self.w = window
        self.conns: dict[str, deque] = defaultdict(deque)
        self.fails: dict[str, deque] = defaultdict(deque)
        self.ports: dict[str, dict] = defaultdict(dict)
        self.dsts: dict[str, dict] = defaultdict(dict)

    @staticmethod
    def _expire_map(m: dict, cutoff: float) -> None:
        for k in [k for k, t in m.items() if t <= cutoff]:
            del m[k]

    def add(self, src: str, t: float, dst: str | None, dst_port, conn_state) -> dict:
        cutoff = t - self.w
        c, f = self.conns[src], self.fails[src]
        c.append(t)
        while c and c[0] <= cutoff:
            c.popleft()
        if conn_state in FAILED_STATES:
            f.append(t)
        while f and f[0] <= cutoff:
            f.popleft()
        p, d = self.ports[src], self.dsts[src]
        p[str(dst_port)] = max(t, p.get(str(dst_port), t))
        d[str(dst)] = max(t, d.get(str(dst), t))
        self._expire_map(p, cutoff)
        self._expire_map(d, cutoff)
        n = len(c)
        return {"conn_count_60s": n, "distinct_dst_ports_60s": len(p), "distinct_dst_hosts_60s": len(d),
                "fail_ratio_60s": round(len(f) / n, 4) if n else 0.0}


def add_window_features(flows: pd.DataFrame) -> pd.DataFrame:
    """flows needs ts (epoch s), src_ip, dst_ip, dst_port, conn_state; must be processed in time order."""
    flows = flows.sort_values("ts", kind="stable").reset_index(drop=True)
    agg = WindowAggregator()
    feats = [agg.add(r.src_ip, r.ts, r.dst_ip, r.dst_port, r.conn_state)
             for r in flows[["src_ip", "ts", "dst_ip", "dst_port", "conn_state"]].itertuples(index=False)]
    return pd.concat([flows, pd.DataFrame(feats)], axis=1)


def reference_histograms(X: pd.DataFrame, bins: int = 10) -> dict:
    """Quantile bin edges + training proportions per numeric feature (for PSI drift)."""
    ref = {}
    for c in NUMERIC:
        v = X[c].dropna().to_numpy(dtype=float)
        if len(v) < 50:
            continue
        edges = np.unique(np.quantile(v, np.linspace(0, 1, bins + 1)))
        if len(edges) < 3:
            continue
        counts, _ = np.histogram(np.clip(v, edges[0], edges[-1]), bins=edges)
        ref[c] = {"edges": edges.tolist(), "props": (counts / counts.sum()).tolist()}
    return ref


def psi(expected: list[float], actual: list[float], eps: float = 1e-4) -> float:
    e, a = np.clip(np.array(expected), eps, None), np.clip(np.array(actual), eps, None)
    return float(np.sum((a - e) * np.log(a / e)))
