"""Performance benchmark against a running SENTINELX API (Phase 20).

python -m perf.bench --url http://localhost:8000 --org demo --label baseline --out ../docs/perf/run.json

Measures (all numbers come from this run, nothing is estimated):
  * ingestion throughput (events/s, end to end: parse -> store -> detect -> alert) and request latency
  * alert generation latency (burst sent -> alert visible through the API)
  * API latency p50/p95/p99 under concurrent read load (alerts, overview, search, timeseries)
  * search latency per query type
  * ML inference latency (if a production model exists)
  * server process CPU / RSS (when run on the same host)
"""
import argparse
import json
import statistics
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import httpx

PASSWORD = "Demo!Passw0rd#2026"


def pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    k = (len(xs) - 1) * p / 100
    f, c = int(k), min(int(k) + 1, len(xs) - 1)
    return round((xs[f] + (xs[c] - xs[f]) * (k - f)) * 1000, 2)


def summary(lat):
    return {"n": len(lat), "p50_ms": pct(lat, 50), "p95_ms": pct(lat, 95), "p99_ms": pct(lat, 99),
            "mean_ms": round(statistics.mean(lat) * 1000, 2) if lat else None}


def proc_stats():
    try:
        import psutil
        procs = [p for p in psutil.process_iter(["cmdline"]) if p.info["cmdline"] and "uvicorn" in " ".join(p.info["cmdline"])]
        procs += [c for p in procs for c in p.children(recursive=True)]
        return {"rss_mb": round(sum(p.memory_info().rss for p in procs) / 2**20, 1),
                "cpu_seconds": round(sum(sum(p.cpu_times()[:2]) for p in procs), 2), "processes": len(procs)}
    except Exception as e:
        return {"error": str(e)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--org", default="demo")
    ap.add_argument("--label", default="run")
    ap.add_argument("--batches", type=int, default=20)
    ap.add_argument("--batch-size", type=int, default=1000)
    ap.add_argument("--ingest-concurrency", type=int, default=2)
    ap.add_argument("--read-seconds", type=int, default=20)
    ap.add_argument("--read-concurrency", type=int, default=8)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    c = httpx.Client(base_url=a.url, timeout=300)
    tok = c.post("/api/v1/auth/login", json={"organization": a.org, "email": f"admin@{a.org}.example.com",
                                             "password": PASSWORD}).json()["access_token"]
    H = {"Authorization": f"Bearer {tok}"}
    key = c.post("/api/v1/admin/sources", headers=H, json={"name": f"bench-{uuid.uuid4().hex[:6]}", "source_type": "zeek",
                                                           "expected_interval_seconds": 3600}).json()["ingest_key"]
    res = {"label": a.label, "at": datetime.now(timezone.utc).isoformat(), "config": vars(a), "server_before": proc_stats()}

    # 1. Ingestion throughput (realistic mix: background flows from many hosts).
    base = (datetime.now(timezone.utc) - timedelta(minutes=30)).timestamp()
    run = uuid.uuid4().int % 200

    def batch(b):
        evs = [{"ts": base + b * 0.5 + i * 0.0004, "uid": f"B{run}-{b}-{i}", "id.orig_h": f"10.{run % 250}.{b % 250}.{i % 250 + 1}",
                "id.orig_p": 1024 + i, "id.resp_h": f"10.200.0.{i % 40 + 1}", "id.resp_p": [443, 80, 53, 22][i % 4],
                "proto": "tcp", "conn_state": "SF", "orig_bytes": 500 + i % 900, "resp_bytes": 4000 + i % 9000,
                "duration": 0.2 + (i % 10) / 10, "orig_pkts": 6, "resp_pkts": 8} for i in range(a.batch_size)]
        t = time.perf_counter()
        r = c.post("/api/v1/ingest/events", headers={"X-Source-Key": key}, json={"events": evs, "origin": "synthetic"})
        r.raise_for_status()
        return time.perf_counter() - t, r.json()["accepted"]

    t0 = time.perf_counter()
    with ThreadPoolExecutor(a.ingest_concurrency) as ex:
        out = list(ex.map(batch, range(a.batches)))
    wall = time.perf_counter() - t0
    accepted = sum(n for _, n in out)
    res["ingestion"] = {"events": accepted, "wall_seconds": round(wall, 2), "events_per_second": round(accepted / wall, 1),
                        "request_latency": summary([t for t, _ in out]),
                        "note": f"{a.batch_size}-event batches, {a.ingest_concurrency} concurrent senders; includes "
                                "parse, dedup, store, detection, UEBA and alerting (inline bus)"}

    # 2. Alert generation latency: a brute-force burst, then poll until the alert is visible.
    k2 = c.post("/api/v1/admin/sources", headers=H, json={"name": f"bench-auth-{uuid.uuid4().hex[:6]}",
                                                          "source_type": "linux_auth"}).json()["ingest_key"]
    ip = f"198.18.{run % 250}.{int(time.time()) % 250}"
    now = datetime.now(timezone.utc)
    lines = [f"{now:%b} {now.day:>2} {(now - timedelta(seconds=30 - i)):%H:%M:%S} bench sshd[1]: Failed password for root "
             f"from {ip} port {40000 + i} ssh2" for i in range(12)]
    t = time.perf_counter()
    c.post("/api/v1/ingest/events", headers={"X-Source-Key": k2}, json={"events": lines, "origin": "synthetic"})
    seen = None
    while time.perf_counter() - t < 30:
        items = c.get("/api/v1/alerts", headers=H, params={"entity": ip, "limit": 5}).json()["items"]
        if items:
            seen = time.perf_counter() - t
            break
        time.sleep(0.05)
    res["alert_generation_latency_ms"] = round(seen * 1000, 1) if seen else None

    # 3. API latency under concurrent read load.
    endpoints = [("/api/v1/alerts", {"limit": 50}), ("/api/v1/analytics/overview", {}),
                 ("/api/v1/events/search", {"limit": 50, "category": "authentication"}),
                 ("/api/v1/events/search", {"limit": 50, "ip": "203.0.113.45"}), ("/api/v1/analytics/timeseries", {}),
                 ("/api/v1/incidents", {}), ("/api/v1/auth/me", {})]
    lat: dict[str, list] = {f"{p}?{json.dumps(q)}": [] for p, q in endpoints}
    errors = 0
    status_counts: dict[int, int] = {}
    stop = time.perf_counter() + a.read_seconds
    lock = threading.Lock()

    def reader(i):
        nonlocal errors
        cl = httpx.Client(base_url=a.url, timeout=30, headers=H)
        j = i
        while time.perf_counter() < stop:
            p, q = endpoints[j % len(endpoints)]
            j += 1
            t = time.perf_counter()
            r = cl.get(p, params=q)
            dt = time.perf_counter() - t
            with lock:
                status_counts[r.status_code] = status_counts.get(r.status_code, 0) + 1
                if r.status_code == 200:
                    lat[f"{p}?{json.dumps(q)}"].append(dt)
                else:
                    errors += 1

    t0 = time.perf_counter()
    with ThreadPoolExecutor(a.read_concurrency) as ex:
        list(ex.map(reader, range(a.read_concurrency)))
    all_lat = [x for v in lat.values() for x in v]
    res["api_read_load"] = {"concurrency": a.read_concurrency, "seconds": a.read_seconds,
                            "requests": len(all_lat), "errors": errors, "status_counts": status_counts,
                            "throughput_rps": round(len(all_lat) / (time.perf_counter() - t0), 1),
                            "overall": summary(all_lat), "by_endpoint": {k: summary(v) for k, v in lat.items()}}

    # 4. Search latency (sequential, cold-ish).
    queries = {"text": {"q": "failed"}, "ip": {"ip": "203.0.113.45"}, "username": {"username": "alice"},
               "category+severity": {"category": "network", "severity": ["low", "informational"]},
               "time range 1h": {"start": (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()}}
    res["search_latency"] = {}
    for name, q in queries.items():
        ts = []
        for _ in range(15):
            t = time.perf_counter()
            r = c.get("/api/v1/events/search", headers=H, params={**q, "limit": 50})
            ts.append(time.perf_counter() - t)
        res["search_latency"][name] = summary(ts) | {"total_hits": r.json().get("total")}

    # 5. ML inference latency via the API (production model).
    models = c.get("/api/v1/models", headers=H).json()
    prod = [m for m in models if m["production_version"]]
    if prod:
        feats = {"duration": 0.3, "bytes_out": 400, "bytes_in": 0, "packets_out": 2, "packets_in": 0, "transport": "tcp",
                 "conn_state": "S0", "dst_port": 80, "conn_count_60s": 400, "distinct_dst_ports_60s": 1,
                 "distinct_dst_hosts_60s": 1, "fail_ratio_60s": 0.6}
        ts = []
        for _ in range(200):
            t = time.perf_counter()
            c.post("/api/v1/models/score", headers=H, json={"model_id": prod[0]["id"], "features": feats})
            ts.append(time.perf_counter() - t)
        res["ml_inference_api"] = {"model": prod[0]["name"], **summary(ts),
                                   "note": "HTTP round trip incl. auth; in-pipeline scoring cost is the "
                                           "sentinelx_ml_inference_seconds metric"}
    else:
        res["ml_inference_api"] = "skipped: no production model"
    m = c.get("/metrics").text
    res["server_metrics_excerpt"] = [ln for ln in m.splitlines() if ln.startswith((
        "sentinelx_ml_inference_seconds_count", "sentinelx_ml_inference_seconds_sum", "sentinelx_pipeline_latency_seconds_count",
        "sentinelx_pipeline_latency_seconds_sum", "sentinelx_alert_latency_seconds_count", "sentinelx_alert_latency_seconds_sum"))]
    res["kafka_consumer_lag"] = "n/a for inline bus; measured via sentinelx_kafka_consumer_lag when SENTINELX_BUS=kafka"
    res["server_after"] = proc_stats()
    print(json.dumps(res, indent=2))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(res, f, indent=2)


if __name__ == "__main__":
    main()
