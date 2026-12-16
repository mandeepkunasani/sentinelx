# Threat detection methodology

SENTINELX layers four independent detectors. Each produces *suspicious activities*; Alert
Management turns them into alerts with a risk score and an itemized explanation. No single
detector's output is treated as proof of an attack.

```
normalized event ─┬─ threshold / correlation rules  (Redis windows, event-time)
                  ├─ threat-intel indicator match   (enrichment, never blocking)
                  ├─ ML model scoring               (production-approved version only)
auth events ──────┴─ UEBA baselines                 (per-user behavior)
                         │
                 suspicious activity ──► dedup/merge by rule+entity ──► alert (risk 0-100 + why)
```

## 1. Rules (default set, editable per organization)

| Key | Type | Fires when | Severity | ATT&CK |
|---|---|---|---|---|
| auth.bruteforce.v1 | threshold | ≥10 failed logins from one source IP in 5 min | high | T1110.001 |
| auth.spray.v1 | threshold (distinct) | ≥5 distinct usernames failing from one IP in 10 min | high | T1110.003 |
| auth.success_after_failures.v1 | correlation | success for a user after ≥5 failures in 15 min | critical | T1110, T1078 |
| net.portscan.v1 | threshold (distinct) | ≥25 distinct destination ports from one source in 60 s | medium | T1046 |
| net.dos.v1 | threshold | ≥1000 connections to one destination in 60 s | high | T1498/T1499 |
| net.conn_failures.v1 | threshold | ≥100 rejected/unanswered connections from one source in 5 min | low | T1046 |
| ids.suricata_high.v1 / medium.v1 | threshold | high-severity signature / ≥5 medium from one source | high / medium | — |
| intel.ip_match.v1 | indicator match | src/dst IP on a live indicator with confidence ≥50 | medium (high if malicious ≥80) | — |
| web.scanner_like.v1 | threshold | ≥40 HTTP 404s from one client in 60 s | medium | T1595.003 |
| web.suspicious_path.v1 | threshold | ≥3 traversal / injection / sensitive-file probes | low | T1190 |
| win.lockout / priv_group_add / log_cleared | threshold=1 | 4740 / 4728·4732 / 1102 | medium / medium / high | T1110 / T1098 / T1070.001 |
| linux.sudo_failures.v1 | threshold | ≥3 sudo failures by a user in 10 min | medium | T1548.003 |
| app.error_burst.v1 | threshold | ≥50 error-level app logs from one service in 5 min | low | — |
| ueba.* (4 rules) | behavioral | see §3 | low/medium | T1078, T1110 |
| ml.network_anomaly.v1 | ml | production model flags a flow (inactive until a model is approved) | medium | — |

**Windows are keyed on event time**, not arrival time, so late or replayed data is judged by when
it happened. Each window is a Redis sorted set (`member = event id` or the distinct value), which
makes redelivery idempotent and lets any number of detection workers share state. After a rule
fires for an entity it re-emits at most once per 60 s; further occurrences merge into the open
alert instead of creating new ones.

## 2. Alert creation, suppression and grouping

* **Correlation key** = `rule key | entity` (e.g. `auth.bruteforce.v1|src_ip=203.0.113.45`).
  An open alert with the same key absorbs new occurrences (`occurrence_count`, `last_seen_at`,
  more evidence) for the rule's suppression window — *duplicate alert suppression*.
  A Postgres advisory lock on the key prevents two workers creating twins.
* **Grouping:** a new alert on an entity that already has open alerts from *other* rules in the
  last hour is grouped under the earliest one and gets a multi-rule risk bonus.
* **Evidence:** every triggering event is linked through `alert_events` and kept for the
  evidence retention period even after raw events expire.

## 3. Behavioral analytics (UEBA)

Per-user baselines (`entity_baselines`) are built incrementally and can be rebuilt from 30 days
of history (`jobs.baselines`). Detectors only run once a user has ≥20 successful logins.

| Detector | Signal |
|---|---|
| login_time | P(login hour), smoothed over neighbouring hours, < 2 % |
| new_source_ip | successful login from an IP never seen for this user |
| new_device | Windows logon from a workstation never used by this user (only if the user already has device history; SSH `hostname` is the *server*, so it is not a device) |
| failed_spike | today's failures > max(10, mean + 3σ) of the user's last 30 days (≥7 days of history) |

**Analyst feedback:** marking a UEBA alert *false positive* adds the value (hour, IP, device) to
that user's allow-list. For threshold rules, false-positive verdicts accumulate in
`detection_rules.tuning`; at ≥5 FPs and ≥50 % FP rate, the system *suggests* a higher threshold
(just above the largest count seen in FP alerts). An administrator applies it explicitly; it is
never auto-applied.

## 4. Threat intelligence

Indicators come from documented feeds (`reference_url` required) or manual entry, with type
normalization (IPv4/6, domain, URL, sha256, email), confidence (0–100), tags, expiry and a
50-entry history. Matches feed the `intel.ip_match` rule and add +6 to +15 risk to any alert on
that entity. **A feed hit never blocks traffic**; it raises priority and explains why.
If the intel service is unavailable, detection continues and `sentinelx_intel_unavailable_total` increments.

## 5. Machine learning

See `ml-methodology.md`. Only a version an administrator approved for production is used. The
whole batch is scored in one vectorized call. If scoring fails, the rest of the pipeline continues
and `sentinelx_ml_unavailable_total` increments.

## 6. Risk score (0–100)

| Component | Points |
|---|---|
| Rule severity base | critical 85 · high 65 · medium 45 · low 25 · info 10 |
| Volume over threshold | min(10, 3·log2(observed/threshold)) |
| Detector confidence > 0.5 | (confidence − 0.5) × 20 |
| Threat intel on entity | malicious ≥80 %: +15 · malicious: +10 · suspicious: +6 |
| Recurrence | + (occurrences − 1), max 5 |
| Other rules on the same entity within 1 h | +5 each, max 10 |

Effective severity is the higher of the rule severity and the risk band (≥85 critical, ≥65 high,
≥45 medium). Every alert stores the breakdown, which the UI shows as "Why this alert fired".

## 7. What "confidence" means

`detector_confidence` is how strongly a detector's *own* signal fired:
* rules: 1.0 when the threshold or correlation condition is met;
* classifiers: the model's probability output (uncalibrated against real-world base rates);
* anomaly models: the share of normal validation traffic that scored lower.

It is **not** the probability that an attack occurred. At real-world base rates, where attacks
are a tiny fraction of events, even accurate detectors produce many false positives, which is
why every alert goes to an analyst with its evidence.
