# SENTINELX — System Architecture

SENTINELX is a **defensive** SOC/SIEM platform. It ingests telemetry from systems the
organization controls (or approved datasets / synthetic traffic), normalizes it, detects
suspicious behavior with rules + ML, and drives alert triage and incident response.
It performs no scanning, exploitation, or payload interception.

## 1. Deployment shape

Twelve logical services share one Python codebase (`backend/app/services/*`, `backend/app/ml/*`).
Each pipeline stage is a Kafka consumer group with its own worker process
(`python -m app.workers <group>`), and the API serves the REST/WebSocket services. This is a
*modular monolith split by deploy target*: one codebase stays interview-sized, while the
boundaries (table ownership, topic contracts, consumer groups) are real and separately scalable.

Two interchangeable bus transports run the **same handlers with the same retry/DLQ code**:

| `SENTINELX_BUS` | Where pipeline stages run | Use |
|---|---|---|
| `inline` | Inside the API process, FIFO queue drained per request | Laptop dev, CI, tests (Postgres + Redis only) |
| `kafka` | Worker deployments consuming topics, manual offset commit after success | `docker compose up`, Kubernetes |

| Code | Service |
|---|---|
| `services/auth.py`, `core/deps.py`, `core/rbac.py` | 1 Authentication & Authorization |
| `services/ingestion.py`, `services/parsers.py` | 2 Log Collection |
| `services/detection.py:handle_network_telemetry`, `services/analytics.py:/network` | 3 Network Telemetry |
| `services/processing.py`, `bus.py` | 4 Event Processing |
| `services/detection.py`, `services/ueba.py` | 5 Threat Detection Engine |
| `ml/inference.py`, `ml/api.py` | 6 ML Inference |
| `services/intel.py` | 7 Threat Intelligence |
| `services/alerts.py` | 8 Alert Management |
| `services/incidents.py` | 9 Incident Response |
| `services/analytics.py`, `services/search.py` | 10 Analytics (+ search) |
| `services/notifications.py`, `services/realtime.py` | 11 Notification |
| `services/admin.py`, `jobs.py` | 12 Administrator |

```mermaid
flowchart LR
  subgraph Sources["Authorized sources"]
    L[Linux auth/syslog] ; W[Windows Security] ; Z[Zeek conn/dns] ; S[Suricata eve.json] ; A[App / web logs]
  end
  Sources -->|HTTPS + per-source key| LC[Log Collection]
  LC -->|raw.security.events| K[(Kafka)]
  K --> EP[Event Processing<br/>normalize · mask · dedup]
  EP --> PG
  EP -->|normalized.security.events| K
  EP -.mirror.-> OS[(OpenSearch<br/>optional)]
  K --> NT[Network Telemetry]
  K --> TD[Threat Detection Engine<br/>rules · UEBA]
  TD <-->|gRPC/HTTP| ML[ML Inference]
  TD <--> TI[Threat Intel]
  TD -->|suspicious.activities| K
  K --> AM[Alert Management]
  AM -->|threat.alerts| K
  AM --> PG[(PostgreSQL)]
  K --> NS[Notification]
  K --> IR[Incident Response]
  IR -->|incident.events| K
  UI[React SOC UI] -->|REST + Socket.IO| GW[API Gateway / Auth]
  GW --> AM & IR & AN[Analytics] & ADM[Administrator]
  AN --> OS
  ML --> MLF[(MLflow registry)]
  GW --> R[(Redis<br/>sessions · rate limits · counters)]
```

## 2. Services, responsibilities, data ownership

A service is the **only writer** to the tables it owns; others read through its API or
consume its Kafka events. Ownership is enforced in code review and, in k8s, by separate
Postgres roles with `GRANT`s limited to owned tables.

| # | Service | Responsibility | Owns (writes) | Produces | Consumes |
|---|---|---|---|---|---|
| 1 | Auth & Authorization | Login, JWT + refresh, MFA (TOTP), RBAC checks, sessions | `users`, `user_sessions`, `roles`, `permissions`, `role_permissions` | `authentication.events` (platform logins) | — |
| 2 | Log Collection | Ingest APIs (single, batch, file, JSON), per-source keys, validation, source health | `security_sources` | `raw.security.events` | — |
| 3 | Network Telemetry | Zeek/NetFlow metadata parsing, connection aggregates, top talkers | `network_events` | `network.telemetry` | `normalized.security.events` |
| 4 | Event Processing | Timestamp + field normalization, dedup, source tagging, DLQ | OpenSearch `events-*` indices | `normalized.security.events`, `authentication.events` | `raw.security.events` |
| 5 | Threat Detection Engine | Threshold/correlation rules, UEBA baselines, calls ML + Intel | `detection_rules` | `suspicious.activities` | normalized, auth, network topics |
| 6 | ML Inference | Load approved model versions, score feature vectors, drift stats | `detection_models`, `model_versions` | metrics | HTTP from (5) |
| 7 | Threat Intelligence | Feed sync, indicator store, expiry, lookup API | `threat_sources`, `threat_indicators` | — | HTTP from (5) |
| 8 | Alert Management | Create, correlate, suppress, group, assign, resolve alerts; evidence copy | `alerts`, `alert_events`, `security_events` (evidence) | `threat.alerts` | `suspicious.activities` |
| 9 | Incident Response | Lifecycle, assignments, notes/timeline, playbooks, reports | `incidents`, `incident_assignments`, `incident_notes`, `incident_alerts` | `incident.events` | `threat.alerts` |
| 10 | Analytics | Dashboard aggregates, KPIs, search API | none (reads OpenSearch + PG replicas) | — | — |
| 11 | Notification | Policy evaluation, in-app + email delivery, dedup | `notifications` | — | `threat.alerts`, `incident.events` |
| 12 | Administrator | Orgs, users/roles admin, source + rule + feed config, system health | `organizations`, `audit_logs` (shared append) | — | — |

`audit_logs` is append-only and written by every service through one shared helper;
a DB trigger blocks UPDATE/DELETE.

## 3. Event flow (one failed-SSH-login burst, end to end)

```mermaid
sequenceDiagram
  participant Src as Lab Linux host
  participant LC as Log Collection
  participant K as Kafka
  participant EP as Event Processing
  participant OS as OpenSearch
  participant TD as Detection Engine
  participant ML as ML Inference
  participant AM as Alert Mgmt
  participant PG as Postgres
  participant UI as SOC UI
  Src->>LC: POST /api/v1/ingest/batch (X-Source-Key)
  LC->>LC: schema validate, size limits, source lookup
  LC->>K: raw.security.events (key=source_id)
  LC-->>Src: 202 {accepted, rejected[]}
  K->>EP: consume (group: event-processing)
  EP->>EP: parse sshd line → normalized event, UTC time, sha256 dedup_hash
  EP->>OS: index (id = dedup_hash → idempotent)
  EP->>K: normalized.security.events + authentication.events (key=src_ip)
  K->>TD: consume (group: detection)
  TD->>TD: sliding window: 31 login_failed from 10.0.0.5 in 300s ≥ 10
  TD->>ML: score features (optional, rule-dependent)
  TD->>K: suspicious.activities {rule, entity, evidence_ids, factors}
  K->>AM: consume (group: alerts)
  AM->>PG: open alert with same correlation_key? → bump count : insert alert + copy evidence
  AM->>K: threat.alerts
  AM-->>UI: Socket.IO "alert.created"
```

Failure handling: each consumer retries with exponential backoff (3 attempts, in-process),
then publishes the original message plus error metadata to `<topic>.dlq`. Nothing is dropped
silently. Offsets are committed **after** the side effect succeeds (at-least-once), and
every side effect is idempotent (OpenSearch doc id = dedup hash; Postgres unique
`(organization_id, dedup_hash)`; alert suppression by `correlation_key`).

## 4. API contracts (v1, REST under `/api/v1`)

All routes need `Authorization: Bearer <access JWT>` except login/refresh/ingest.
Ingest uses a per-source key. Every response error uses
`{"error": {"code", "message", "details"}}`. Lists use cursor pagination
`?limit=&cursor=` → `{"items": [...], "next_cursor": ...}`.

| Service | Method & path | Permission | Notes |
|---|---|---|---|
| Auth | `POST /auth/login` | public | → `{access_token, refresh_token}` or `{mfa_required, mfa_token}` |
| Auth | `POST /auth/mfa/verify` | mfa_token | TOTP code |
| Auth | `POST /auth/refresh` · `POST /auth/logout` | refresh token | rotation + reuse detection revokes the family |
| Auth | `GET /auth/sessions` · `DELETE /auth/sessions/{id}` | self | login history |
| Ingest | `POST /ingest/events` · `/ingest/batch` · `/ingest/file` | source key | ≤ 5 MB, ≤ 5 000 events/batch, 202 Accepted |
| Events | `GET /events/search` | `events:read` | q, time range, ip, user, category, severity |
| Events | `GET /events/{id}/related` | `events:read` | same src_ip/user ±15 min |
| Alerts | `GET /alerts` · `GET /alerts/{id}` | `alerts:read` | |
| Alerts | `POST /alerts/{id}/acknowledge` · `/assign` · `/escalate` · `/resolve` · `/comments` | `alerts:write` | each writes alert.history + audit_log |
| Alerts | `POST /alerts/{id}/feedback` | `alerts:write` | true/false positive → UEBA thresholds |
| Incidents | `POST /incidents` · `PATCH /incidents/{id}` | `incidents:write` | state machine enforced server-side |
| Incidents | `POST /incidents/{id}/transition` | `incidents:write` (`incidents:close` for CLOSED) | |
| Incidents | `GET /incidents/{id}/report` | `events:export` | PDF/Markdown |
| Rules | `GET/POST/PUT /rules` | `rules:read` / `rules:write` | definition JSON-schema validated |
| Models | `GET /models` · `POST /models/{id}/versions/{v}/approve` · `/rollback` | `models:read` / `models:approve` | |
| Intel | `GET /intel/lookup?value=` · `GET/POST /intel/sources` | `intel:read` / `intel:write` | |
| Admin | `/admin/users` · `/admin/roles` · `/admin/sources` · `/admin/audit` | `users:*`, `roles:write`, `sources:*`, `audit:read` | |
| Analytics | `GET /analytics/overview` · `/timeseries` | `events:read` | backs the dashboard |

WebSocket (Socket.IO, namespace `/live`, JWT on connect, room per org):
`alert.created`, `alert.updated`, `incident.updated`, `metrics.tick` (events/min, lag).

## 5. Cross-cutting decisions

| Decision | Choice | Why |
|---|---|---|
| Event store | Postgres `security_events` is the system of record with short raw retention (evidence rows kept longer); OpenSearch mirrors every event when enabled | One consistent store for detection, evidence and FK integrity; OpenSearch adds scale search. Changed from the Phase 2 plan (OpenSearch-only) because evidence needs FKs and dedup constraints |
| Detection state | Redis sorted sets scored by *event time* | Shared by all detection workers; replaying old data gives the same detections as live |
| Bus messages | Batch envelopes (≤500 events) | One DB round trip per batch; measured 5× throughput gain (docs/performance-report.md) |
| Delivery semantics | At-least-once + idempotent consumers | Exactly-once across Kafka→OpenSearch→PG isn't achievable cheaply; idempotency is |
| Tenancy | `organization_id` on every tenant row, filtered in a repository layer | One shared schema; row-level security is a Phase 18 hardening option |
| Enums | VARCHAR + CHECK | New values without `ALTER TYPE` migrations |
| Model governance | DB constraint: production ⇒ approved_by + approved_at; one production version per model | "No auto-deploy without approval" is enforced, not just promised |
| Confidence | `detector_confidence` is named for what it is | It is not P(attack), and the UI says so |
| Demo vs real | `origin` column (`ingested`/`synthetic`/`dataset`) on every event | Spec: clearly separate demo data |
