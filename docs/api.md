# API reference

Generated from the live OpenAPI schema (`docs/openapi.json`; interactive docs at `/api/docs`).
All `/api/v1` routes require `Authorization: Bearer <access token>` except login/register/refresh/MFA verify and
ingestion (which uses `X-Source-Key`). Errors: `{"error": {"code", "message", "details"}}`.

## auth

| Method | Path | Permission | Notes |
|---|---|---|---|
| POST | `/api/v1/auth/login` | public |  |
| POST | `/api/v1/auth/logout` | (any signed-in user) |  |
| GET | `/api/v1/auth/me` | (any signed-in user) |  |
| POST | `/api/v1/auth/mfa/enable` | (any signed-in user) |  |
| POST | `/api/v1/auth/mfa/setup` | (any signed-in user) |  |
| POST | `/api/v1/auth/mfa/verify` | public |  |
| POST | `/api/v1/auth/password` | (any signed-in user) |  |
| POST | `/api/v1/auth/refresh` | public |  |
| POST | `/api/v1/auth/register` | public | Bootstraps a new organization with its first Super Administrator. |
| GET | `/api/v1/auth/sessions` | (any signed-in user) | Login history for the current user (most recent 50). |
| DELETE | `/api/v1/auth/sessions/{session_id}` | (any signed-in user) |  |

## ingestion

| Method | Path | Permission | Notes |
|---|---|---|---|
| POST | `/api/v1/ingest/events` | source key |  |
| POST | `/api/v1/ingest/file` | source key |  |
| POST | `/api/v1/ingest/sources/{source_id}/upload` | sources:write | Analyst/admin UI upload (e.g. a log file from an authorized lab host). |

## events

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/events/entity/history` | events:read | Event history for an IP or username: daily counts by category + recent events. |
| GET | `/api/v1/events/export/csv` | events:read, events:export | Authorized investigation export. Audited. |
| GET | `/api/v1/events/lookup/incident/{short_id}` | incidents:read |  |
| GET | `/api/v1/events/search` | events:read |  |
| GET | `/api/v1/events/{event_id}` | events:read |  |
| GET | `/api/v1/events/{event_id}/related` | events:read | Same source IP, destination IP or username within +-N minutes: the analyst's pivot view. |

## alerts

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/alerts` | alerts:read |  |
| GET | `/api/v1/alerts/{alert_id}` | alerts:read |  |
| POST | `/api/v1/alerts/{alert_id}/acknowledge` | alerts:write |  |
| POST | `/api/v1/alerts/{alert_id}/assign` | alerts:write |  |
| POST | `/api/v1/alerts/{alert_id}/comments` | alerts:write |  |
| POST | `/api/v1/alerts/{alert_id}/escalate` | alerts:write |  |
| POST | `/api/v1/alerts/{alert_id}/feedback` | alerts:write |  |
| POST | `/api/v1/alerts/{alert_id}/resolve` | alerts:write |  |
| POST | `/api/v1/alerts/{alert_id}/status` | alerts:write |  |

## incidents

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/incidents` | incidents:read |  |
| POST | `/api/v1/incidents` | incidents:write |  |
| GET | `/api/v1/incidents/playbooks` | incidents:read |  |
| GET | `/api/v1/incidents/{incident_id}` | incidents:read |  |
| PATCH | `/api/v1/incidents/{incident_id}` | incidents:write |  |
| POST | `/api/v1/incidents/{incident_id}/actions` | playbooks:execute |  |
| POST | `/api/v1/incidents/{incident_id}/alerts` | incidents:write |  |
| POST | `/api/v1/incidents/{incident_id}/assign` | incidents:write |  |
| POST | `/api/v1/incidents/{incident_id}/checklist/{index}` | incidents:write |  |
| POST | `/api/v1/incidents/{incident_id}/evidence` | incidents:write |  |
| POST | `/api/v1/incidents/{incident_id}/notes` | incidents:write |  |
| POST | `/api/v1/incidents/{incident_id}/playbook` | incidents:write |  |
| GET | `/api/v1/incidents/{incident_id}/report` | incidents:read, events:export |  |
| POST | `/api/v1/incidents/{incident_id}/transition` | incidents:write |  |

## threat-intel

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/intel/indicators` | intel:read |  |
| POST | `/api/v1/intel/indicators` | intel:write |  |
| DELETE | `/api/v1/intel/indicators/{indicator_id}` | intel:write |  |
| GET | `/api/v1/intel/lookup` | intel:read |  |
| GET | `/api/v1/intel/sources` | intel:read |  |
| POST | `/api/v1/intel/sources` | intel:write |  |
| PATCH | `/api/v1/intel/sources/{source_id}` | intel:write |  |
| POST | `/api/v1/intel/sources/{source_id}/import` | intel:write |  |
| POST | `/api/v1/intel/sources/{source_id}/sync` | intel:write |  |

## analytics

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/analytics/live` | events:read | Per-minute network counters maintained by the network-telemetry consumer (last 30 min). |
| GET | `/api/v1/analytics/network` | events:read |  |
| GET | `/api/v1/analytics/overview` | events:read |  |
| GET | `/api/v1/analytics/rules` | rules:read |  |
| GET | `/api/v1/analytics/timeseries` | events:read |  |

## notifications

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/notifications` | (any signed-in user) |  |
| GET | `/api/v1/notifications/policies` | org:admin |  |
| PUT | `/api/v1/notifications/policies` | org:admin |  |
| POST | `/api/v1/notifications/read-all` | (any signed-in user) |  |
| POST | `/api/v1/notifications/{notification_id}/read` | (any signed-in user) |  |

## admin

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/admin/audit` | audit:read |  |
| GET | `/api/v1/admin/dead-letters` | sources:read |  |
| POST | `/api/v1/admin/dead-letters/{dl_id}/{action}` | sources:write |  |
| GET | `/api/v1/admin/health` | sources:read |  |
| POST | `/api/v1/admin/maintenance/{job}` | org:admin |  |
| GET | `/api/v1/admin/organization` | org:admin |  |
| PATCH | `/api/v1/admin/organization` | org:admin |  |
| GET | `/api/v1/admin/permissions` | users:read |  |
| GET | `/api/v1/admin/roles` | users:read |  |
| POST | `/api/v1/admin/roles` | roles:write |  |
| PUT | `/api/v1/admin/roles/{role_id}` | roles:write |  |
| GET | `/api/v1/admin/rules` | rules:read |  |
| POST | `/api/v1/admin/rules` | rules:write |  |
| PUT | `/api/v1/admin/rules/{rule_id}` | rules:write |  |
| POST | `/api/v1/admin/rules/{rule_id}/apply-suggestion` | rules:write | Analyst feedback produced a threshold suggestion; an admin applies it explicitly. |
| POST | `/api/v1/admin/rules/{rule_id}/toggle` | rules:write |  |
| GET | `/api/v1/admin/sources` | sources:read |  |
| POST | `/api/v1/admin/sources` | sources:write |  |
| PATCH | `/api/v1/admin/sources/{source_id}` | sources:write |  |
| POST | `/api/v1/admin/sources/{source_id}/rotate-key` | sources:write |  |
| GET | `/api/v1/admin/users` | users:read |  |
| POST | `/api/v1/admin/users` | users:write |  |
| PATCH | `/api/v1/admin/users/{user_id}` | users:write |  |
| POST | `/api/v1/admin/users/{user_id}/reset-mfa` | users:write |  |
| POST | `/api/v1/admin/users/{user_id}/unlock` | users:write |  |

## models

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/api/v1/models` | models:read |  |
| POST | `/api/v1/models/monitoring/run` | models:approve |  |
| POST | `/api/v1/models/score` | models:read | Ad-hoc inference against the production version (analyst 'what would the model say?'). |
| POST | `/api/v1/models/train` | models:approve | Starts a training job. New versions are registered as *candidates* only. |
| GET | `/api/v1/models/train/{job_id}` | models:read |  |
| GET | `/api/v1/models/versions/{version_id}` | models:read |  |
| POST | `/api/v1/models/versions/{version_id}/approve` | models:approve |  |
| POST | `/api/v1/models/versions/{version_id}/archive` | models:approve |  |
| PUT | `/api/v1/models/versions/{version_id}/threshold` | models:approve |  |
| POST | `/api/v1/models/versions/{version_id}/validate` | models:approve | Gate before approval: artifact integrity + it loads + it scores + held-out metrics meet the bar. |
| POST | `/api/v1/models/{model_id}/rollback` | models:approve |  |

## internal

| Method | Path | Permission | Notes |
|---|---|---|---|
| POST | `/internal/ml/score` | public | Used by detection workers when SENTINELX_ML_INFERENCE_URL points at a separate ML service. |
| POST | `/internal/ml/score_batch` | public |  |

## health

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/health/live` | public |  |
| GET | `/health/ready` | public |  |

## misc

| Method | Path | Permission | Notes |
|---|---|---|---|
| GET | `/metrics` | public |  |

## WebSocket

Socket.IO at path `/ws/socket.io`, namespace `/live`; connect with `auth: {token: <access JWT>}`.
Clients join their organization's room and receive `alert.created`, `alert.updated`, `incident.updated`, `notification`.
