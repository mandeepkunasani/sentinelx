# Performance report

All numbers below were **measured** on the build machine. None are estimates. Raw results are in
`docs/perf/*.json` and `docs/perf/measurements.log`; the harness is `backend/perf/bench.py` (Locust profile: `backend/perf/locustfile.py`).

## Test configuration

| Item | Value |
|---|---|
| Host | Cloud sandbox, **2 vCPU**, shared by API, PostgreSQL 16, Redis 7 *and* the benchmark client |
| Software | Python 3.13, FastAPI/uvicorn, SQLAlchemy 2, psycopg 3 |
| Bus | `inline` (all pipeline stages run in the API process; Kafka was not available in the sandbox) |
| Data | Demo org with ~19k prior events, 24 alerts; production model `network-xgboost v1` enabled |
| Ingestion load | 15 batches × 1,000 Zeek flows, 2 concurrent senders, end to end (parse → mask → dedup → store → rules + ML + UEBA → alerts) |
| Read load | 8 concurrent clients for 15 s, round-robin over alerts, overview, two searches, timeseries, incidents, me |
| Rate limiting | Run 1 at the default 300 req/min per IP. Runs 2–3 raised it for the single benchmark IP (otherwise the limiter is what gets measured) |

## Results

| Metric | Run 1 — baseline | Run 2 — batched ML scoring | Run 3 — + 2 API workers |
|---|---|---|---|
| Ingestion throughput (events/s) | 35.1 | 604.7 | 1293.0 |
| Ingest request p50 / p95 (1,000-event batch, ms) | 56,071 / 60,392 | 3,314 / 3,970 | 1,362 / 2,386 |
| Alert generation latency (burst sent → alert in API, ms) | 98.2 | 82.4 | 156.0 |
| API read throughput (req/s, 8 clients) | 27.7 | 59.0 | 51.8 |
| API p50 / p95 / p99 (ms) | 130.51 / 396.46 / 468.63 | 101.42 / 295.8 / 355.11 | 117.95 / 330.75 / 408.65 |
| API errors during read load | 6222 non-200 responses (status codes not recorded; consistent with the 300/min per-IP limiter: ~6,600 requests in 15 s from one IP) | 0 | 0 |
| Search p95: IP / username / text (ms) | 15.33 / 43.1 / 83.1 | 12.62 / 24.52 / 111.58 | 61.35 / 84.48 / 276.08 |
| ML scoring via API p50 / p95 (ms, incl. HTTP + auth) | 35.9 / 63.51 | 33.7 / 50.85 | 80.04 / 99.89 |
| Server RSS after run (MB) / processes | 465.0 / 7 | 405.9 / 4 | 706.7 / 7 |
| Kafka consumer lag | n/a (inline bus) | n/a (inline bus) | n/a (inline bus) |

## Optimizations and their measured effect

### 1. Batch the UEBA baseline locks (ingestion of auth logs, 10k events, `tests/test_volume.py`)

| Step | Throughput |
|---|---|
| Baseline: one `INSERT…ON CONFLICT` + `SELECT…FOR UPDATE` per event | 215 events/s |
| One upsert + one ordered `SELECT…FOR UPDATE` per batch (sorted to avoid deadlocks) | 231–260 events/s: the bottleneck moved to alert upserts |
| Collapse activities with the same correlation key within a batch, plus a 60 s per-user UEBA re-emit cooldown (6,000 → ~100 alert upserts) | **1,138 events/s** (5.3×) |

### 2. Vectorized ML scoring (network flows with a production model)

Run 1 scored each flow with its own model call, which dominated: 35 events/s. Scoring the whole batch in one
`transform` + `predict` gives **605 events/s (17×)**. Per-model cost, same artifact, 1,000 flows:

| Model | single-row call (ms) | batched (ms/row) | speedup |
|---|---|---|---|
| network-autoencoder | 13.891 | 0.0175 | 791.6× |
| network-isolation-forest | 24.806 | 0.0372 | 666.5× |
| network-random-forest | 67.864 | 0.0819 | 829.1× |
| network-xgboost | 16.26 | 0.0196 | 828.0× |

### 3. Second API worker process

Ingestion is CPU-bound Python, so a second uvicorn worker **doubled throughput again (605 → 1,293 events/s)**.
Read latency did *not* improve (p95 296 → 331 ms, search slower): with 2 vCPUs shared by two API
workers, PostgreSQL, Redis and the 8-thread benchmark client, the extra process competes for the same cores.
On real hardware, or in Kubernetes with separate worker pods, read and ingest paths scale independently.

## Interpretation and limits

* **End to end, 1,293 events/s ≈ 4.6 M events/hour on 2 vCPUs**, including detection and alerting, not just storage.
* Kafka mode (`docker compose up`) splits stages into separately scalable consumer groups. It was **not benchmarked here**
  because the sandbox had no Kafka broker; run `make up` then `make bench` to measure lag/throughput on your machine.
* The benchmark client shares the CPUs it is measuring, so these figures are a floor, not a ceiling.
* No soak test was run (hours-long), and no multi-node test. Capacity planning beyond this is extrapolation and isn't claimed.

## Reproduce

```bash
make api   # or: uvicorn app.main:app --port 8000 --workers 2
make demo && make train   # then approve a model in the UI (Models → Validate → Approve)
cd backend && SENTINELX_RATE_LIMIT_PER_MINUTE=1000000 python -m perf.bench --label mine --out ../docs/perf/mine.json
locust -f perf/locustfile.py --host http://localhost:8000   # interactive load profile
```
