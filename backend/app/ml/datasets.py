"""Dataset loaders -> common flow schema (ts?, src_ip?, dst_port, transport, duration, bytes_*,
packets_*, conn_state, window aggregates?, label, attack_type, group).

Public datasets must be downloaded by the user (licenses/size); paths are passed explicitly.
  * UNSW-NB15 (UNSW Canberra): the 4 raw CSVs (UNSW-NB15_1..4.csv, no header) or the
    training/testing-set CSVs (with header).
  * CIC-IDS2017 / CSE-CIC-IDS2018 (Canadian Institute for Cybersecurity): CICFlowMeter CSVs.

Mapping caveats (documented in docs/dataset-documentation.md):
  * CIC CSVs have no connection state and no source IP in some releases; window aggregates
    are only computed when timestamps + source IPs exist. Missing features stay NaN and are
    imputed, so models trained on these datasets rely on fewer behavioral signals.
  * UNSW `ct_*` features count over the last 100 connections, not 60 seconds; we do NOT map them
    onto our 60 s features (different semantics would silently corrupt the model).
"""
from pathlib import Path

import numpy as np
import pandas as pd

from app.ml.features import add_window_features
from app.ml.synthetic import generate

UNSW_COLS = ["srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes", "dbytes", "sttl", "dttl",
             "sloss", "dloss", "service", "Sload", "Dload", "Spkts", "Dpkts", "swin", "dwin", "stcpb", "dtcpb",
             "smeansz", "dmeansz", "trans_depth", "res_bdy_len", "Sjit", "Djit", "Stime", "Ltime", "Sintpkt",
             "Dintpkt", "tcprtt", "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl", "ct_flw_http_mthd",
             "is_ftp_login", "ct_ftp_cmd", "ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm",
             "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "Label"]
UNSW_STATE = {"FIN": "SF", "CON": "SF", "INT": "S0", "REQ": "S0", "RST": "REJ", "ECO": "OTH", "CLO": "SF",
              "ACC": "SF", "PAR": "OTH", "URN": "OTH", "no": "OTH"}


def load_synthetic(seed: int = 7, **kw) -> pd.DataFrame:
    return add_window_features(generate(seed=seed, **kw))


def load_unsw(paths: list[str]) -> pd.DataFrame:
    frames = []
    for p in paths:
        head = Path(p).open().readline()
        has_header = "label" in head.lower()
        df = pd.read_csv(p, header=0 if has_header else None, names=None if has_header else UNSW_COLS,
                         low_memory=False)
        df.columns = [c.strip() for c in df.columns]
        lower = {c.lower(): c for c in df.columns}
        get = lambda name: df[lower[name.lower()]] if name.lower() in lower else pd.Series(np.nan, index=df.index)  # noqa
        out = pd.DataFrame({
            "src_ip": get("srcip"), "dst_ip": get("dstip"), "dst_port": pd.to_numeric(get("dsport"), errors="coerce"),
            "transport": get("proto"), "duration": get("dur"), "bytes_out": get("sbytes"), "bytes_in": get("dbytes"),
            "packets_out": get("spkts"), "packets_in": get("dpkts"),
            "conn_state": get("state").map(lambda s: UNSW_STATE.get(str(s), "OTH")),
            "ts": pd.to_numeric(get("stime"), errors="coerce"),
            "label": pd.to_numeric(get("label"), errors="coerce").fillna(0).astype(int),
            "attack_type": get("attack_cat").fillna("benign").astype(str).str.strip().str.lower()
            .replace({"": "benign", "normal": "benign", "nan": "benign"})})
        frames.append(out)
    df = pd.concat(frames, ignore_index=True)
    return _finish(df)


def load_cicids(paths: list[str]) -> pd.DataFrame:
    frames = []
    for p in paths:
        df = pd.read_csv(p, low_memory=False, encoding="latin-1")
        df.columns = [c.strip() for c in df.columns]
        col = lambda *names: next((df[n] for n in names if n in df), pd.Series(np.nan, index=df.index))  # noqa
        label = col("Label").astype(str).str.strip()
        fwd_len = col("Total Length of Fwd Packets", "TotLen Fwd Pkts")
        bwd_len = col("Total Length of Bwd Packets", "TotLen Bwd Pkts")
        proto = pd.to_numeric(col("Protocol"), errors="coerce").map({6: "tcp", 17: "udp", 1: "icmp"})
        ts = pd.to_datetime(col("Timestamp"), errors="coerce", dayfirst=True)
        out = pd.DataFrame({
            "src_ip": col("Source IP", "Src IP"), "dst_ip": col("Destination IP", "Dst IP"),
            "dst_port": pd.to_numeric(col("Destination Port", "Dst Port"), errors="coerce"),
            "transport": proto, "duration": pd.to_numeric(col("Flow Duration"), errors="coerce") / 1e6,
            "bytes_out": pd.to_numeric(fwd_len, errors="coerce"), "bytes_in": pd.to_numeric(bwd_len, errors="coerce"),
            "packets_out": pd.to_numeric(col("Total Fwd Packets", "Tot Fwd Pkts"), errors="coerce"),
            "packets_in": pd.to_numeric(col("Total Backward Packets", "Tot Bwd Pkts"), errors="coerce"),
            "conn_state": np.nan, "ts": ts.astype("int64", errors="ignore") / 1e9 if ts.notna().any() else np.nan,
            "label": (label.str.upper() != "BENIGN").astype(int),
            "attack_type": label.str.lower().where(label.str.upper() != "BENIGN", "benign")})
        frames.append(out.replace([np.inf, -np.inf], np.nan))
    return _finish(pd.concat(frames, ignore_index=True))


def _finish(df: pd.DataFrame) -> pd.DataFrame:
    """Add window aggregates only when the data has real timestamps and source IPs."""
    has_time = df["ts"].notna().mean() > 0.95 and df["src_ip"].notna().mean() > 0.95
    if has_time:
        df = add_window_features(df.dropna(subset=["ts"]))
    df["group"] = df["src_ip"].astype(str) if df["src_ip"].notna().any() else (df.index // 5000).astype(str)
    return df


def load(dataset: str, paths: list[str] | None = None, **kw) -> pd.DataFrame:
    if dataset == "synthetic":
        return load_synthetic(**kw)
    if not paths:
        raise ValueError(f"{dataset} needs --path to the downloaded CSV file(s)")
    if dataset == "unsw-nb15":
        return load_unsw(paths)
    if dataset in ("cic-ids2017", "cse-cic-ids2018"):
        return load_cicids(paths)
    raise ValueError("dataset must be synthetic, unsw-nb15, cic-ids2017 or cse-cic-ids2018")
