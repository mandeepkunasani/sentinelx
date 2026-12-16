"""Synthetic network-flow generator for controlled experiments (Phase 7).

Produces a time-ordered stream of Zeek-conn-like flows from benign hosts and attacker hosts.
It deliberately includes *hard cases* so metrics are not trivially perfect:
  * benign "monitoring" hosts that touch many ports (scan-like but authorized),
  * benign "backup" hosts with very large transfers (exfil-like volume),
  * benign random connection failures,
  * slow, low-rate scans and brute force that barely stand out.
Every row is labelled with `attack_type` ("benign" or the attack). All addresses are from
private / documentation ranges. Nothing here sends traffic anywhere.
"""
import json

import numpy as np
import pandas as pd

SERVERS = [f"10.2.0.{i}" for i in range(1, 21)]
EXTERNAL = [f"203.0.113.{i}" for i in range(1, 50)]  # TEST-NET-3
SERVICE_MIX = [(443, "tcp", 0.45), (80, "tcp", 0.15), (53, "udp", 0.2), (22, "tcp", 0.05), (445, "tcp", 0.05),
               (3389, "tcp", 0.02), (5432, "tcp", 0.05), (25, "tcp", 0.03)]


def _rng(seed):
    return np.random.default_rng(seed)


def _benign(rng, host: str, start: float, dur: float, rate: float, kind: str = "client") -> list[dict]:
    n = rng.poisson(rate * dur)
    ts = np.sort(start + rng.uniform(0, dur, n))
    ports = np.array([s[0] for s in SERVICE_MIX])
    protos = np.array([s[1] for s in SERVICE_MIX])
    probs = np.array([s[2] for s in SERVICE_MIX])
    probs /= probs.sum()
    rows = []
    for t in ts:
        if kind == "monitor":   # authorized health checks over many ports: hard negative
            port, proto = int(rng.choice([22, 80, 443, 3389, 5432, 6379, 8080, 9100, 9090, 161])), "tcp"
            dst = str(rng.choice(SERVERS))
            out_b, in_b = int(rng.integers(60, 400)), int(rng.integers(0, 2000))
            state = "SF" if rng.random() > 0.15 else str(rng.choice(["REJ", "S0"]))
            d = float(rng.exponential(0.05))
        elif kind == "backup":  # huge nightly-style transfers: hard negative for exfil
            port, proto, dst = 443, "tcp", str(rng.choice(EXTERNAL[:5]))
            out_b, in_b = int(rng.lognormal(18, 1.0)), int(rng.lognormal(9, 1))
            state, d = "SF", float(rng.lognormal(4, 0.8))
        else:
            i = rng.choice(len(ports), p=probs)
            port, proto = int(ports[i]), str(protos[i])
            dst = str(rng.choice(SERVERS if rng.random() < 0.7 else EXTERNAL))
            if port == 53:
                out_b, in_b, d = int(rng.integers(40, 120)), int(rng.integers(80, 500)), float(rng.exponential(0.02))
            elif port == 22:
                out_b, in_b, d = int(rng.lognormal(9, 1.5)), int(rng.lognormal(10, 1.5)), float(rng.lognormal(3, 1.5))
            else:
                out_b, in_b, d = int(rng.lognormal(7, 1.0)), int(rng.lognormal(10, 2.0)), float(rng.lognormal(0, 1.2))
            r = rng.random()
            state = "SF" if r > 0.04 else ("S0" if r > 0.02 else "REJ")
            if state != "SF":
                out_b, in_b, d = int(rng.integers(0, 80)), 0, float(rng.exponential(1))
        rows.append(_row(rng, t, host, dst, port, proto, d, out_b, in_b, state, "benign"))
    return rows


def _row(rng, t, src, dst, port, proto, d, out_b, in_b, state, atype):
    return {"ts": float(t), "src_ip": src, "dst_ip": dst, "src_port": int(rng.integers(1024, 65535)),
            "dst_port": int(port), "transport": proto, "duration": round(float(d), 6), "bytes_out": int(out_b),
            "bytes_in": int(in_b), "packets_out": max(1, int(out_b / rng.uniform(80, 1400)) + (1 if out_b else 0)),
            "packets_in": int(in_b / rng.uniform(80, 1400)) + (1 if in_b else 0), "conn_state": state,
            "attack_type": atype, "label": int(atype != "benign")}


def _portscan(rng, host, start, dur, slow=False) -> list[dict]:
    rows, t = [], start + rng.uniform(0, dur * 0.3)
    targets = list(rng.choice(SERVERS, size=int(rng.integers(1, 4)), replace=False))
    ports = rng.permutation(np.arange(1, 1025))[: int(rng.integers(150, 900))]
    for p in ports:
        t += rng.exponential(4.0 if slow else 0.05)
        if t > start + dur:
            break
        state = str(rng.choice(["REJ", "S0", "SF"], p=[0.6, 0.35, 0.05]))
        rows.append(_row(rng, t, host, str(rng.choice(targets)), p, "tcp", rng.exponential(0.01),
                         0 if state != "SF" else int(rng.integers(40, 200)), 0, state, "port_scan"))
    return rows


def _dos(rng, host, start, dur) -> list[dict]:
    rows, t0 = [], start + rng.uniform(0, dur * 0.5)
    target = str(rng.choice(SERVERS[:3]))
    n = int(rng.integers(3000, 6000))
    ts = np.sort(t0 + rng.uniform(0, rng.uniform(60, 240), n))
    for t in ts:
        state = str(rng.choice(["S0", "SF", "RSTO"], p=[0.55, 0.35, 0.1]))
        rows.append(_row(rng, t, host, target, 80, "tcp", rng.exponential(0.3),
                         int(rng.integers(40, 600)), int(rng.integers(0, 300)) if state == "SF" else 0, state, "dos"))
    return rows


def _bruteforce(rng, host, start, dur, slow=False) -> list[dict]:
    rows, t = [], start + rng.uniform(0, dur * 0.3)
    target = str(rng.choice(SERVERS))
    port = int(rng.choice([22, 22, 3389]))
    for _ in range(int(rng.integers(150, 600))):
        t += rng.exponential(10.0 if slow else 0.8)
        if t > start + dur:
            break
        state = str(rng.choice(["SF", "RSTO", "S0"], p=[0.7, 0.25, 0.05]))
        rows.append(_row(rng, t, host, target, port, "tcp", rng.lognormal(0.3, 0.5),
                         int(rng.normal(2600, 400)), int(rng.normal(3200, 500)), state, "brute_force"))
    return rows


def _exfil(rng, host, start, dur) -> list[dict]:
    rows, t = [], start + rng.uniform(0, dur * 0.5)
    for _ in range(int(rng.integers(5, 25))):
        t += rng.exponential(120)
        if t > start + dur:
            break
        rows.append(_row(rng, t, host, str(rng.choice(EXTERNAL[20:])), int(rng.choice([443, 8443, 53])), "tcp",
                         rng.lognormal(5, 1), int(rng.lognormal(18.5, 1.2)), int(rng.lognormal(8, 1)), "SF",
                         "exfiltration"))
    return rows


def generate(n_clients: int = 40, n_monitors: int = 2, n_backup: int = 2, attackers_per_type: int = 4,
             duration_s: float = 7200.0, seed: int = 7, start: float = 1_767_225_600.0) -> pd.DataFrame:
    """Returns a time-ordered flow DataFrame. ~70k rows with defaults; ~15% attack."""
    rng = _rng(seed)
    rows: list[dict] = []
    for i in range(n_clients):
        rows += _benign(rng, f"10.1.{i // 250}.{i % 250 + 10}", start, duration_s, rng.uniform(0.03, 0.4))
    for i in range(n_monitors):
        rows += _benign(rng, f"10.3.0.{i + 10}", start, duration_s, 0.5, "monitor")
    for i in range(n_backup):
        rows += _benign(rng, f"10.4.0.{i + 10}", start, duration_s, 0.01, "backup")
    a = 0
    for k in range(attackers_per_type):
        for fn, kw in ((_portscan, {"slow": k == 0}), (_dos, {}), (_bruteforce, {"slow": k == 0}), (_exfil, {})):
            a += 1
            rows += fn(rng, f"172.16.{a // 250}.{a % 250 + 10}", start, duration_s, **kw)
    df = pd.DataFrame(rows).sort_values("ts", kind="stable").reset_index(drop=True)
    df["group"] = df["src_ip"]
    return df


def to_zeek_conn(df: pd.DataFrame) -> list[str]:
    """Render flows as Zeek JSON conn.log lines (for the demo simulator / ingestion tests)."""
    out = []
    for r in df.itertuples(index=False):
        out.append(json.dumps({"ts": r.ts, "uid": f"C{abs(hash((r.ts, r.src_ip, r.src_port))) % 10**12:012d}",
                               "id.orig_h": r.src_ip, "id.orig_p": r.src_port, "id.resp_h": r.dst_ip,
                               "id.resp_p": r.dst_port, "proto": r.transport, "duration": r.duration,
                               "orig_bytes": r.bytes_out, "resp_bytes": r.bytes_in, "conn_state": r.conn_state,
                               "orig_pkts": r.packets_out, "resp_pkts": r.packets_in}))
    return out
