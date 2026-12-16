# Testing report

**Result of the final run: 69/69 backend tests passed (65.6 s), 3/3 browser end-to-end tests passed
(10.5 s, Google Chrome), frontend type-check and production build clean.**

Environment: PostgreSQL 16, Redis 7, Python 3.13, Node 22. Tests run against **real Postgres
through the real Alembic migrations** (not `create_all`) and real Redis, using the inline bus with
zero retry delays.

## Suites

| File | Tests | Covers |
|---|---|---|
| `test_schema.py` | 16 | DB constraints that encode spec rules: dedup, INET validation, port ranges, append-only audit trigger, model approval gate, single production version, alert/incident invariants, RBAC seed, demo-data labelling |
| `test_auth.py` | 12 | Login, enumeration-safe errors, lockout/unlock, refresh rotation + reuse detection, logout revocation, TOTP MFA flow, password policy, RBAC matrix, denial auditing, privilege-escalation blocks, tenant isolation, security headers |
| `test_parsers.py` | 14 | All 9 source parsers, invalid-record handling (7 cases), timestamp normalization (epoch s/ms, offsets, future rejection), masking |
| `test_pipeline.py` | 17 | End-to-end API → bus → store → detection → alerts; scenarios below; search, export permissions, file ingestion, dashboard KPIs from real data |
| `test_incidents.py` | 4 | Lifecycle enforcement, checklist/notes/report, permission splits (close, response actions), confirmation and owned-target checks, evidence hashing, single active lead, notifications |
| `test_ml.py` | 5 | Host-level split without leakage, no identifier features, offline/live feature parity, train → register → validate → approve → live ML alert → second version → rollback → tampered artifact refused, CIC-IDS column mapping |
| `test_volume.py` | 1 | 10,000 events end to end, all stored, throughput floor |
| `frontend/e2e/soc.spec.ts` | 3 | Analyst login → dashboard → alert detail → acknowledge → comment; auditor sees no write controls; admin navigates every section |

## Phase 19 test scenarios → evidence

| # | Scenario | Test | Verified behavior |
|---|---|---|---|
| 1 | Normal authentication activity | `test_scenario1_normal_authentication_no_alert` | 30 normal logins → 0 alerts |
| 2 | Repeated failed logins | `test_scenario2_repeated_failed_logins_raise_explained_alert` | 1 brute-force alert, observed ≥10 vs threshold 10, risk breakdown, ≥10 evidence events, confidence disclaimer |
| 3 | Unusual network traffic | `test_scenario3_port_scan_detected_from_zeek` | 40-port REJ sweep → 1 port-scan alert; source tops "unusual sources" |
| 4 | Duplicate event ingestion | `test_scenario4_duplicate_ingestion_is_idempotent` | Same 5 events sent 4× (incl. in-batch dupes) → 5 stored |
| 5 | Kafka consumer interruption | `test_scenario5_consumer_interruption_retry_then_dlq_and_replay` | Transient failures retried to success; persistent failure → DLQ with attempts/error; replay re-publishes |
| 6 | Invalid event payloads | `test_scenario6_invalid_payloads_rejected_and_kept` + `test_invalid_records_raise_parse_error` | Per-record reasons returned, rejects stored in DLQ, bad key 401, empty batch 422 |
| 7 | Threat intel unavailable | `test_scenario7_threat_intel_match_and_outage` | Match raises a high/critical alert; with intel raising errors, rule detection still alerts |
| 8 | ML inference unavailable | `test_scenario8_ml_unavailable_falls_back_to_rules` | Scoring raises → port-scan rule still alerts |
| 9 | False-positive feedback | `test_scenario9_false_positive_feedback_tunes_rule` + `test_ueba_new_source_ip_after_baseline` | 5 FPs → threshold suggestion, *not* auto-applied; admin applies → rule v2; UEBA allow-list learns the IP |
| 10 | High-volume ingestion | `test_high_volume_ingestion_all_events_stored` | 10,000/10,000 stored; 1,138 events/s end to end in one process |

## Bugs the tests and live runs caught (and fixes)

| Found by | Problem | Fix |
|---|---|---|
| Auth tests | Test client host `testclient` written into an `INET` column | `client_ip` validates IPs and discards non-IPs (also hardens against forged `X-Forwarded-For`) |
| Parser tests | Linux-auth parser passed `fields` twice | Single merge helper |
| UEBA test | Nested JSONB mutated in place, so SQLAlchemy saw no change and **baselines silently weren't saved** | Deep-copy before mutation |
| ML test | Alert objects read after their session closed | Upsert returns a summary built inside the session |
| Audit | Long route paths overflowed `resource_id` | Truncate to 64 |
| Volume test | 215 events/s | See performance report (5.3× and 17× fixes) |
| Demo run | "New device" fired on SSH logins because `hostname` is the *server* | Devices come from the client workstation only, and only when device history exists |

## How to run

```bash
make infra && make test                      # backend (needs Postgres + Redis)
make api & make web & make demo && make e2e   # browser tests
```
CI (`.github/workflows/ci.yml`) runs lint, migration drift check (`alembic check`), the backend
suite, dependency audit, type-check/build, the e2e suite against a seeded stack, and image builds.

## Not covered

* Kafka integration against a live broker (no broker in the build sandbox). The consumer loop,
  commit-after-success and lag export are implemented but tested only through the shared
  `deliver` retry/DLQ path.
* OpenSearch mirroring/query against a live cluster.
* SMTP delivery against a real mail server.
* Penetration testing, fuzzing, chaos and soak tests.
