# Kafka Topics

Created by `infra/kafka/create-topics.sh` (auto-create is disabled on the broker).
Each topic has a `.dlq` twin. Producer: `acks=all`, idempotent, gzip; the API returns 202 only
after Kafka acknowledged the batch. Every message is a **batch envelope** (≤500 items):

```json
{ "schema": "normalized_event/v1", "topic": "normalized.security.events", "org": "<org uuid>",
  "key": "<partition key>", "trace_id": "…", "produced_at": "2026-12-16T05:45:00+00:00", "items": [ … ] }
```

| Consumer group | Topic(s) | Handler |
|---|---|---|
| `sentinelx-event-processing` | raw.security.events | `processing.handle_raw` |
| `sentinelx-detection` | normalized.security.events | `detection.handle_normalized` (rules, intel, batched ML) |
| `sentinelx-network-telemetry` | network.telemetry | `detection.handle_network_telemetry` (live counters) |
| `sentinelx-ueba` | authentication.events | `ueba.handle_auth` |
| `sentinelx-alerts` | suspicious.activities | `alerts.handle_suspicious` |
| `sentinelx-notifications` | threat.alerts, incident.events | `notifications.handle_alert / handle_incident` |

**Delivery:** `enable_auto_commit=False`; offsets are committed after the handler and its retries
(0.05 s, 0.25 s, 1 s backoff) finish. Parse/validation errors (`ParseError`, `NonRetryable`) skip
retries. Exhausted or non-retryable messages are written to the Postgres `dead_letters` table
(inspect/replay/dismiss in the admin UI) **and** the topic's `.dlq`. One bad record in a raw batch
is dead-lettered on its own; the rest of the batch continues.

**Idempotency:** events (`UNIQUE(org, dedup_hash)` + OpenSearch `_id = dedup_hash`), detection
windows (ZADD by event id), alerts (advisory lock + correlation-key merge), evidence links
(composite PK), notifications (`UNIQUE(recipient, channel, dedup_key)`).

| Topic | Partitions | Key | Producer → Consumer group | Retention | Why this key |
|---|---|---|---|---|---|
| raw.security.events | 6 | source_id | Log Collection → `event-processing` | 7 d | Keeps per-source order for multi-line parsing |
| normalized.security.events | 6 | src_ip (fallback source_id) | Event Processing → `detection`, `network-telemetry` | 7 d | Same entity → same partition → windowed counts without cross-partition joins |
| network.telemetry | 6 | src_ip | Network Telemetry → `detection` | 3 d | Highest volume; scan detection groups by source |
| authentication.events | 3 | username | Event Processing → `ueba` | 7 d | Per-user baselines stay on one consumer |
| suspicious.activities | 3 | correlation_key | Detection → `alerts` | 14 d | Suppression/dedup of the same rule+entity is serialized |
| threat.alerts | 3 | organization_id | Alert Mgmt → `notifications`, `incidents`, `ws-fanout` | 30 d | |
| incident.events | 1 | incident_id | Incident Response → `notifications`, `analytics` | 30 d | Strict lifecycle ordering |

DLQ messages carry `original_topic`, `handler`, `error_type`, `error_message`, `failed_at` and
the original `payload`.

Consumer lag (`highwater − position` per partition) is exported every 10 s to Prometheus
(`sentinelx_kafka_consumer_lag`) and Redis (admin health page). Prometheus alert: lag > 10,000 for 5 min.
