# SENTINELX — phase report (Phases 1–23)

Build environment: 2 vCPU Linux sandbox, Python 3.13, Node 22, PostgreSQL 16, Redis 7, Google
Chrome. No Docker daemon, Kafka broker or OpenSearch was available, so those parts were validated
statically (config parsing) and through the shared code paths, as noted per phase.

**Final results:** 69/69 backend tests · 3/3 browser E2E · frontend type-check + build clean ·
`alembic check` reports no model/migration drift · full demo run through the API produced 21
alerts across 13 threat categories · 4 models trained, one validated and approved through the real
API gate.

| Phase | Implemented (key files) | Verified by | Limitations |
|---|---|---|---|
| 1 Stack | All listed technologies; `backend/requirements.txt`, `frontend/package.json` | install + import checks | Python 3.13 used for tests; images target 3.12 |
| 2 Architecture | 12 services mapped to modules, table ownership, API contracts, event flow; `docs/architecture.md` | doc + code mapping table | Modular monolith (one codebase, separate deployables), not separate repos |
| 3 Auth & RBAC | Argon2id, JWT + rotating refresh + reuse detection, TOTP MFA, lockout, sessions/login history, 5 roles × 23 permissions, audit; `services/auth.py`, `core/deps.py`, `core/rbac.py` | `test_auth.py` (12) | No SSO/WebAuthn; refresh token in sessionStorage |
| 4 Log collection | 9 parsers, unified event, timestamp/field normalization, dedup, validation, masking, API/batch/file; `services/parsers.py`, `ingestion.py`, `processing.py` | `test_parsers.py` (14), scenarios 4, 6 | No syslog/UDP listener (HTTP sink; use Vector/Fluent Bit) |
| 5 Streaming | Kafka topics + DLQs, producer, 6 consumer groups, partition keys, retries, DLQ table + replay, idempotent consumers, lag metrics; `bus.py`, `workers.py`, `pipeline.py` | scenario 5, FIFO test; inline bus in all tests | **Kafka path not run against a live broker** |
| 6 Network analytics | Endpoint frequency, protocols, failures, volume, unusual fan-out, timelines, live counters; `services/analytics.py`, `pages/Network.tsx` | scenario 3, e2e screenshot | Geo enrichment intentionally off (no reliable GeoIP DB) |
| 7 ML | IF, RF, XGBoost, AE (PyTorch); features, imputation, scaling, host-level split, GroupKFold tuning, metrics, versioning, persistence, inference API; `app/ml/*` | `test_ml.py` (5), `model-evaluation-report.md` | Public datasets not run here (no download); no sequence model |
| 8 UEBA | Baselines, 4 detectors, feedback allow-lists, rebuild job; `services/ueba.py` | UEBA test, demo run | Per-user only (no host/peer-group baselines) |
| 9 Threat intel | Feeds, import/sync, normalization, confidence, expiry, history, related alerts, no auto-block; `services/intel.py` | scenario 7 | No live feed synced (sandbox network) |
| 10 Alerts | Creation, correlation, suppression, grouping, assignment, escalation, ack, resolution, comments, history, rules, explanations, honest confidence; `services/alerts.py` | scenarios 2, 9, workflow test | — |
| 11 Incidents | Lifecycle, assignments, evidence (hashed), notes/timeline, checklist, playbooks, authorized actions, reports; `services/incidents.py` | `test_incidents.py` (4) | Actions are requests/webhooks, by design |
| 12 Dashboard | 10 KPIs, 7 charts, filters, live updates; `pages/Dashboard.tsx` | e2e + screenshots | — |
| 13 Search | Filters, related events, entity history, incident lookup, audited CSV export, OpenSearch mirror; `services/search.py` | search test | OpenSearch query path untested live |
| 14 Admin | Users, roles, sources, rules (+ tuning), models, feeds, policies, audit, DLQ, health, maintenance; `services/admin.py`, `pages/Admin.tsx` | RBAC + e2e | — |
| 15 Notifications | Policy-driven in-app + email, assignment/escalation/source/model events; `services/notifications.py` | assignment/action tests | SMTP not tested against a real server |
| 16 Database | 26 tables, constraints that encode rules, indexes, 2 migrations, retention job, backup doc; `models/*`, `docs/database.md` | `test_schema.py` (16), `alembic check` | Time partitioning documented, not applied |
| 17 Model monitoring | Version history, metrics, PSI drift, prediction distribution, thresholds, rollback, approval gate, MLflow; `ml/monitoring.py`, `ml/api.py` | ML lifecycle test; MLflow run logged | Drift snapshots need ≥200 production predictions |
| 18 Security | Validation, rate limiting, headers, CORS, audit, masking, secret management, artifact integrity, k8s hardening; `docs/security.md` | auth/RBAC/tenancy/tamper tests | No pen test |
| 19 Testing | 69 backend + 3 E2E; all 10 scenarios | `docs/testing-report.md` | Live Kafka/OpenSearch/SMTP integration not covered |
| 20 Performance | Benchmark harness, Locust profile, 3 measured runs, 2 optimizations; `perf/`, `docs/performance-report.md` | raw JSON in `docs/perf/` | 2 vCPU shared with client; inline bus only |
| 21 DevOps | Dockerfiles, Compose (17 services), k8s (22 objects), Prometheus rules, Grafana dashboard, CI/CD; `infra/`, `.github/` | YAML/JSON parse; CI not executed here | Images not built here (no Docker daemon) |
| 22 Docs | README + 13 docs + OpenAPI + screenshots | — | — |
| 23 Rules | Incremental build, real data only, demo data labelled, no accuracy claim without evaluation, no enterprise-readiness claim, no offensive functionality | this report | — |

## Commands to run

```bash
make setup && make infra && make migrate seed && make test      # backend tests
make api & make web & make demo && make e2e                        # UI + browser tests
make train                                                          # models + evaluation report
cd backend && SENTINELX_RATE_LIMIT_PER_MINUTE=1000000 python -m perf.bench   # benchmark
make up                                                             # full Kafka stack
```

## Next steps (highest value first)

1. Run `make up` on a machine with Docker and execute `make bench` with `SENTINELX_BUS=kafka` to
   measure consumer lag and per-stage scaling.
2. Train on UNSW-NB15 / CIC-IDS2017 and publish the cross-dataset results (train on one, test on the other).
3. Move the refresh token to an HttpOnly cookie, add OIDC SSO, and enable Postgres row-level security.
4. Add a per-host sequence model behind the same approval gate.
5. Range-partition `security_events` by month.
