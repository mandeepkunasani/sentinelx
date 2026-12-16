# Deployment guide

## A. Local development on a Mac (fastest)

Needs Python 3.12+, Node 20+, Docker Desktop (for Postgres + Redis).

```bash
cd sentinelx
make setup            # venv + pip install (incl. PyTorch) + npm install + .env
make infra            # Postgres 16 + Redis 7 in Docker
make migrate seed     # schema + roles/permissions
make api              # terminal 1 → http://localhost:8000/api/docs
make web              # terminal 2 → http://localhost:5173
make demo             # terminal 3 → org "demo", users, sources, labelled synthetic traffic
make train            # train 4 models (candidates) + docs/model-evaluation-report.md
```

Sign in at http://localhost:5173 with organization `demo`, password `Demo!Passw0rd#2026`:

| Email | Role |
|---|---|
| admin@demo.example.com | Super Administrator |
| security_admin@demo.example.com | Security Administrator |
| security_investigator@demo.example.com | Security Investigator |
| soc_analyst@demo.example.com | SOC Analyst |
| read_only_auditor@demo.example.com | Read-Only Auditor |

To turn on ML detection: **Models → network-xgboost → v1 → Validate → Approve**, then run
`make demo` again.

Apple Silicon: every image used is multi-arch. PyTorch installs the native macOS wheel.

## B. Full stack with Docker Compose (Kafka workers, OpenSearch, monitoring)

```bash
cp .env.example .env     # compose overrides the bus to kafka and enables OpenSearch for its containers
make up                  # builds images, creates Kafka topics, migrates, starts everything
docker compose exec api python -m app.demo --url http://localhost:8000
```

| URL | Service |
|---|---|
| http://localhost:8080 | SOC UI (nginx → API) |
| http://localhost:8000/api/docs | API docs |
| http://localhost:3000 | Grafana (admin / `GRAFANA_PASSWORD`, default admin): "SENTINELX platform" dashboard |
| http://localhost:9090 | Prometheus (alert rules: consumer lag, DLQ, latency, ML outage) |
| http://localhost:5000 | MLflow (set via `SENTINELX_MLFLOW_TRACKING_URI`) |

Scale a stage: `docker compose up -d --scale worker-detection=3`. Useful consumers ≤ topic
partitions (6 for raw/normalized/network).

## C. Kubernetes

```bash
docker build -t <registry>/sentinelx/backend:1.0.0 backend && docker push …
docker build -t <registry>/sentinelx/web:1.0.0 frontend && docker push …
kubectl create namespace sentinelx
kubectl -n sentinelx create secret generic sentinelx-secrets --from-literal=…   # see infra/k8s/secret.example.yaml
kubectl apply -k infra/k8s     # migrate Job, API (HPA 2–8), 7 worker deployments, web, ingress (TLS), NetworkPolicies
```

Bring PostgreSQL, Kafka, Redis and OpenSearch as managed services or operators (CloudNativePG,
Strimzi, OpenSearch Operator) and set their TLS endpoints in `infra/k8s/configmap.yaml`.
The model store is a ReadWriteMany PVC shared by the API and detection workers.

## Configuration

All settings are `SENTINELX_*` environment variables (`backend/app/core/config.py`). Key ones:
`ENV`, `DATABASE_URL`, `REDIS_URL`, `BUS` (inline|kafka), `KAFKA_BOOTSTRAP`, `OPENSEARCH_ENABLED`,
`JWT_SECRET`, `FERNET_KEY` (production refuses dev values), `ALLOW_REGISTRATION` (disable after
bootstrap), `CORS_ORIGINS`, `RATE_LIMIT_PER_MINUTE`, `MODEL_DIR`, `ML_INFERENCE_URL`,
`MLFLOW_TRACKING_URI`, `SMTP_*`, `*_RETENTION_DAYS`.

## Connecting real sources (authorized systems only)

Create a source in **Administration → Sources** (the key is shown once), then forward logs:

```bash
# Send a Linux auth log (from a machine you own) as one batch
jq -Rs '{events: split("\n") | map(select(length > 0))}' /var/log/auth.log | \
  curl -s -X POST -H "X-Source-Key: $KEY" -H "Content-Type: application/json" --data-binary @- \
  http://localhost:8000/api/v1/ingest/events

# Zeek (LogAscii::use_json=T) conn.log or Suricata eve.json: upload NDJSON
curl -s -H "X-Source-Key: $KEY" -F file=@eve.json http://localhost:8000/api/v1/ingest/file
```
In production, use Vector/Fluent Bit with an HTTP sink pointing at `/api/v1/ingest/events`.

## Backups and restore

* **PostgreSQL (system of record):** `docker compose exec postgres pg_dump -U sentinelx -Fc sentinelx > backups/sx_$(date +%F).dump`;
  restore with `pg_restore -U sentinelx -d sentinelx --clean <file>`. Production: WAL archiving +
  daily base backups (pgBackRest / provider PITR), target RPO ≤ 5 min, RTO ≤ 1 h, monthly restore drill.
* **Model store:** back up the volume. Artifacts are content-addressed by sha256 in the registry, so
  a restored file that doesn't match is refused rather than silently loaded.
* **OpenSearch:** snapshot repository, daily snapshot of `sentinelx-events-*`. It is a mirror and
  can be rebuilt from Postgres.
* **Redis:** holds only windows, cooldowns, counters and rate limits, all safe to lose (detection
  windows refill within their window length).

## Operations

* Health: `/health/live`, `/health/ready` (DB + schema revision); **Administration → System health**
  (components, consumer lag, worker heartbeats, DLQ, sources).
* DLQ: **Administration → Dead letters**: inspect, replay (re-publishes to the original topic) or dismiss.
* Scheduler jobs (source health 1 min, emails 15 s, intel sync 5 min, intel expiry 1 h, model drift 1 h,
  retention 24 h, UEBA baseline rebuild 24 h) can also be triggered from the health page.
