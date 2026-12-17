# SENTINELX

**Defensive, AI-assisted Security Operations Center / SIEM platform.** It ingests security telemetry
from systems you own, normalizes and streams it, detects suspicious behavior with rules, behavioral
baselines, threat intelligence and machine learning, and runs alert triage and incident response,
with every number on the dashboard computed from real stored data.

![Dashboard](docs/screenshots/dashboard.png)

> **Scope.** Monitor only systems you own or are authorized to monitor, public research datasets,
> or the built-in synthetic generator. SENTINELX contains no scanning, exploitation or payload
> capture, never blocks anything automatically, and labels all demo data as synthetic.

## Live demo

| | |
|---|---|
| App | https://sentinelx-mandeep.netlify.app |
| API | https://sentinelx-api-q7q5.onrender.com (docs at `/docs`) |
| Demo login | organization `demo`, admin@demo.example.com / Demo!Passw0rd#2026 |

Hosted on free tiers (Netlify + Render + Neon). The API sleeps when idle, so the first request after a break can take about a minute. All events and alerts in the demo are synthetic.

## What it does

| Area | Highlights |
|---|---|
| **Ingestion** | 9 source types (Linux auth/syslog, Windows Security, Nginx/Apache, app JSON, iptables/firewall, Zeek, Suricata, NetFlow); API, batch, NDJSON/file; per-source keys; UTC normalization; masking of secrets/cards; SHA-256 dedup; per-record rejection reasons; nothing silently dropped |
| **Streaming** | 7 Kafka topics + DLQs, batch envelopes, idempotent producer, 6 consumer groups, commit-after-success, retry with backoff, replayable dead letters, lag metrics. The same handlers run on an in-process bus for local dev |
| **Detection** | 21 default rules (threshold, distinct-count, correlation, intel match, Windows/Linux/web/IDS), Redis sliding windows keyed on event time, alert suppression and grouping, risk score 0–100 with itemized "why" |
| **UEBA** | Per-user baselines (login hours, source IPs, devices, failure rate), analyst feedback learns benign patterns |
| **ML** | Isolation Forest, Random Forest, XGBoost, PyTorch autoencoder; leakage-safe host-level split; GroupKFold tuning; full metrics; registry with candidate → validated → production (human approval, DB-enforced), sha256-verified artifacts, rollback, PSI drift monitoring, MLflow |
| **Threat intel** | Documented feeds (plain/CSV/JSON/STIX import or URL sync), confidence, expiry, history, related alerts. Enrichment only, never blocking |
| **Response** | Incident lifecycle NEW→TRIAGED→INVESTIGATING→CONTAINMENT→RESOLUTION→CLOSED, playbooks and checklists, timeline, evidence with hashes, authorized response-action *requests*, Markdown reports |
| **Platform** | JWT + rotating refresh tokens with reuse detection, TOTP MFA, 5 roles × 23 permissions enforced server-side, append-only audit log (DB trigger), rate limiting, secure headers, live Socket.IO updates, Prometheus/Grafana, Docker Compose, Kubernetes, CI |

## Measured, not claimed

| | Result | Source |
|---|---|---|
| Backend tests | **69/69 passing** against real PostgreSQL 16 + Redis, through the real migrations | `docs/testing-report.md` |
| Browser E2E | **3/3 passing** (Playwright, Chrome) | `frontend/e2e` |
| Spec test scenarios 1–10 | all covered by named tests | `docs/testing-report.md` |
| End-to-end ingestion (parse → store → rules + ML + UEBA → alerts), 2 vCPU | **1,293 events/s**, up from a 35 events/s baseline after two measured optimizations | `docs/performance-report.md` |
| Alert generation latency (burst → alert visible) | 82–156 ms | same |
| ML on held-out hosts (synthetic data) | XGBoost F1 0.996 · RF 0.998 · Autoencoder 0.982 · Isolation Forest 0.759. Synthetic is easier than reality; read the caveats | `docs/model-evaluation-report.md` |

Not claimed: enterprise readiness (no pen test, no soak or multi-node test), Kafka/OpenSearch
benchmarks (no broker in the build environment), or accuracy on real networks or public datasets
(loaders included, not run here).

## Quick start (macOS / Linux)

macOS prerequisites: `brew install python@3.12 node@22 libomp postgresql@16 redis`

```bash
make setup && make infra && make migrate seed
make api      # http://localhost:8000/api/docs
make web      # http://localhost:5173
make demo     # demo org + labelled synthetic attacks and normal traffic
make train    # 4 models → Models page → Validate → Approve to enable ML detection
```
Sign in: organization `demo`, `admin@demo.example.com` (or `soc_analyst@`, `security_investigator@`,
`security_admin@`, `read_only_auditor@` with the same domain), password `Demo!Passw0rd#2026`.

Full stack with Kafka workers, OpenSearch, Grafana and MLflow: `make up` (see `docs/deployment-guide.md`).

## Architecture

```mermaid
flowchart LR
  S[Authorized sources] -->|HTTPS + source key| LC[Log Collection]
  LC --> K1[(raw.security.events)] --> EP[Event Processing<br/>parse · mask · dedup]
  EP --> PG[(PostgreSQL)]
  EP -.-> OS[(OpenSearch mirror)]
  EP --> K2[(normalized / auth / network)]
  K2 --> TD[Detection<br/>rules · intel · ML]
  K2 --> UE[UEBA]
  TD & UE --> K3[(suspicious.activities)] --> AM[Alert Mgmt<br/>merge · score · explain]
  AM --> K4[(threat.alerts)] --> NS[Notifications]
  AM --> IR[Incident Response]
  TD <--> ML[ML Inference<br/>approved models only]
  UI[React SOC UI] <-->|REST + Socket.IO| API[FastAPI + RBAC]
```

Details: [architecture](docs/architecture.md) · [database & ER diagram](docs/database.md) ·
[Kafka topics](docs/kafka-topics.md) · [API reference](docs/api.md)

## Documentation

| Doc | |
|---|---|
| [Architecture & data flow](docs/architecture.md) | services, ownership, event flow, decisions |
| [Database](docs/database.md) | ER diagram, constraints that encode rules, indexes, retention, backups |
| [API](docs/api.md) · [OpenAPI](docs/openapi.json) | 103 operations with required permission |
| [Kafka topics](docs/kafka-topics.md) | topics, keys, groups, delivery and idempotency |
| [Threat detection methodology](docs/threat-detection-methodology.md) | rules, UEBA, intel, risk scoring, what confidence means |
| [ML methodology](docs/ml-methodology.md) · [Datasets](docs/dataset-documentation.md) · [Evaluation report](docs/model-evaluation-report.md) | features, leakage controls, approval gate, drift, benchmark vs reality |
| [Security](docs/security.md) | controls, guardrails, known gaps |
| [Testing report](docs/testing-report.md) · [Performance report](docs/performance-report.md) | actual results |
| [Deployment guide](docs/deployment-guide.md) | Mac, Compose, Kubernetes, sources, backups, operations |
| [Phase report](docs/phase-reports/phases-01-23.md) | per-phase files, commands, results, limitations |

## Repository layout

```
backend/   FastAPI app (app/services: 12 services · app/ml: ML pipeline · app/bus.py · app/workers.py)
           alembic migrations · tests (69) · perf (benchmark + Locust)
frontend/  React 18 + TypeScript + Vite + Tailwind + Zustand + Recharts + Socket.IO · Playwright e2e
infra/     Kafka topic script · Prometheus rules · Grafana dashboard · Kubernetes manifests
docs/      everything above + screenshots + raw benchmark JSON
```

~7.7k lines of backend Python, 1k of tests, 2.5k of TypeScript, 0.7k of infrastructure config.

## Tech stack

Python 3.12+, FastAPI, Pydantic, SQLAlchemy 2, Alembic, PostgreSQL 16, Redis 7, Apache Kafka
(KRaft), OpenSearch, scikit-learn, XGBoost, PyTorch, pandas/NumPy, MLflow, React, TypeScript, Vite,
Tailwind, Zustand, Recharts, Socket.IO, Prometheus, Grafana, Docker, Kubernetes, GitHub Actions,
Pytest, Playwright, Locust.
