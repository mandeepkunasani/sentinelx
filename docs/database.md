# SENTINELX — Database Design

PostgreSQL 16, managed by Alembic (`backend/alembic`). 20 domain tables + 2 link tables.
Constraint names follow a fixed naming convention so migrations diff cleanly.

## ER diagram

```mermaid
erDiagram
  organizations ||--o{ users : has
  organizations ||--o{ security_sources : has
  organizations ||--o{ detection_rules : has
  organizations ||--o{ alerts : has
  organizations ||--o{ incidents : has
  roles ||--o{ users : "assigned to"
  roles }o--o{ permissions : role_permissions
  users ||--o{ user_sessions : opens
  security_sources ||--o{ security_events : emits
  security_events ||--o| network_events : "extends (1:1)"
  detection_models ||--o{ model_versions : versions
  detection_models ||--o{ detection_rules : "used by ML rules"
  detection_rules ||--o{ alerts : fires
  model_versions ||--o{ alerts : scored
  alerts ||--o{ alert_events : evidence
  security_events ||--o{ alert_events : "cited in"
  alerts ||--o{ alerts : "grouped under"
  incidents }o--o{ alerts : incident_alerts
  incidents ||--o{ incident_assignments : "assigned"
  incidents ||--o{ incident_notes : timeline
  threat_sources ||--o{ threat_indicators : provides
  users ||--o{ notifications : receives
  users ||--o{ audit_logs : "acts in"
```

## Where events live

| Store | What | Retention |
|---|---|---|
| Kafka `raw.security.events` | Original payload batches | 7 days (replay window) |
| Postgres `security_events` (+ `network_events`) | Every normalized, masked event; system of record | `raw_event_retention_days` (30) — rows cited by an alert (`alert_events`) are kept for `evidence_retention_days` (365) |
| OpenSearch `sentinelx-events-YYYY.MM.DD` | Mirror for scale search (when `SENTINELX_OPENSEARCH_ENABLED`) | ISM policy, 30 days hot |
| Redis | Detection windows, cooldowns, live counters, ML monitoring samples, rate limits | TTL'd keys only |

Migration `0002` added `org_counters` (ALR-/INC- numbers), `entity_baselines` (UEBA),
`dead_letters` (DLQ, replayable), `model_monitoring_snapshots` (drift), `received_at` on events
(processing latency), alert entity/category columns and rule `tuning` (feedback statistics).

**Scaling note.** At very high volume, `security_events` should be range-partitioned by
`event_time` (monthly) so retention is `DROP PARTITION` instead of `DELETE`; evidence rows then
move to a non-partitioned `evidence_events` table. Not done here: the measured volume
(docs/performance-report.md) doesn't need it yet.

## Constraints that encode spec rules

| Rule from spec | Enforcement |
|---|---|
| Duplicate event detection | `UNIQUE (organization_id, dedup_hash)` on `security_events` |
| Valid IPs only | `INET` type rejects `999.1.1.1` |
| Ports in range, byte counts ≥ 0 | `CHECK` on `network_events` |
| Audit logs tamper-evident | Trigger `trg_audit_logs_immutable` blocks UPDATE/DELETE |
| No model reaches production unapproved | `CHECK stage<>'production' OR approved_by_id, approved_at NOT NULL` |
| Rollback is a pointer swap | Partial unique index: one `production` version per model |
| ML rules must name their model | `CHECK rule_type<>'ml' OR detection_model_id IS NOT NULL` |
| Risk 0–100, confidence 0–1 | `CHECK` on `alerts` |
| Resolved alerts are timestamped | `CHECK` status ∈ resolved/false_positive ⇒ `resolved_at` |
| Incidents close with resolution notes | `CHECK status<>'closed' OR (closed_at, resolution_notes NOT NULL)` |
| One active lead per incident | Partial unique index on `incident_assignments` |
| Case-insensitive email per org | Unique index on `(organization_id, lower(email))` |
| Secrets never stored in plain text | Columns hold hashes (`refresh_token_hash`, `ingest_key_hash`), encrypted blobs (`mfa_secret_encrypted`) or secret-store references (`api_key_secret_ref`) |

Every one of these is covered by a test in `backend/tests/test_schema.py`.

## Index rationale (hot queries)

| Query | Index |
|---|---|
| Analyst alert queue: open, by severity, newest first | `ix_alerts_queue (org, status, severity, created_at)` |
| "Is there already an open alert for this rule+entity?" (suppression) | partial `ix_alerts_correlation_open` |
| My open alerts | partial `ix_alerts_assignee_open` |
| Incident board | `ix_incidents_board (org, status, severity)` |
| Evidence pivot by IP / user over time | `ix_events_src_ip`, `ix_events_username` |
| Ad-hoc JSON field filters on evidence | GIN on `normalized` |
| Indicator lookup during enrichment | `ix_indicators_lookup (org, type, value)` |
| Expiry sweeper | partial `ix_indicators_expiry` |
| Unread notifications | partial `ix_notifications_inbox` |
| Active sessions per user | partial `ix_user_sessions_active` |

## Retention

Configured in `app/core/config.py`, run by a scheduled job from Phase 4 onward:
raw 30 d · evidence 365 d · audit 730 d · expired indicators archived into `history` then deleted.
Audit purge runs as a maintenance role that disables the immutability trigger only inside
its own transaction, and it logs its own run.

## Backup (documented; automated in Phase 21)

* Local: `docker compose exec postgres pg_dump -U sentinelx -Fc sentinelx > backups/sentinelx_$(date +%F).dump`
* Restore: `pg_restore -U sentinelx -d sentinelx --clean backups/<file>.dump`
* Production target: WAL archiving + daily base backups (pgBackRest or the cloud provider's PITR); RPO ≤ 5 min, RTO ≤ 1 h; monthly restore drill.
* OpenSearch: snapshot repository, daily snapshot of `events-*`.
