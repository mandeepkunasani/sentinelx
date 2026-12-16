# Security documentation

SENTINELX holds sensitive telemetry, so the platform itself is built as a high-value target.

## Scope and ethics guardrails (built in, not just policy)

* **Defensive only.** No scanning, exploitation or packet-payload capture code exists. Network
  analytics use connection metadata only.
* **No automatic blocking.** Threat-intel matches and ML scores raise priority and explain why;
  they never block traffic or accounts.
* **Response actions** require `playbooks:execute`, an explicit `confirm=true`, and a target
  (account or host) that has been *observed in the organization's own monitored telemetry*.
  Denials are audited. Actions are requests, recorded and optionally sent to the organization's
  own webhook; nothing is executed against third-party systems.
* **Demo data is labelled.** Every event carries `origin` (ingested / synthetic / dataset), and
  the UI flags non-live data on the dashboard and on events.

## Authentication

| Control | Implementation |
|---|---|
| Password storage | Argon2id (`argon2-cffi` defaults: t=3, m=64 MiB, p=4) |
| Password policy | 12–128 chars, upper, lower, digit and symbol |
| Login enumeration | Identical response for unknown user / wrong password / locked / disabled; unknown users still run one Argon2 verify (constant work) |
| Lockout | 5 failures → 15 min lock (configurable); admin unlock; every attempt audited |
| Access tokens | HS256 JWT, 15 min, `iss`/`typ`/`sid` claims; session must still be live in the DB on every request |
| Refresh tokens | Opaque `<session>.<secret>`; only sha256 stored; **rotated on every use**; presenting an old secret = reuse → whole session revoked |
| MFA | TOTP (RFC 6238, ±1 step); seed encrypted at rest with Fernet (AES-128-CBC + HMAC); short-lived MFA token between password and code |
| Sessions | List / revoke; password change revokes all other sessions; disabling a user revokes all |
| Production guard | The app refuses to start in `production` with the dev JWT / Fernet secrets |

## Authorization

* 23 permissions × 5 system roles (`core/rbac.py`) plus custom roles. Each route uses
  `Depends(require("perm"))`; permissions are re-read from the DB per request, so role changes
  take effect immediately. The frontend only hides controls; the backend decides.
* Tests cover the role matrix, denial auditing, privilege escalation (cannot mint super_admin,
  cannot grant permissions you lack, `system:admin` reserved) and **tenant isolation** (another
  organization's resources return 404).
* Every query is scoped by `organization_id`. Postgres row-level security is a further hardening
  option (not enabled).

## Input handling

* Pydantic validation on every body/query (lengths, patterns, enums, ranges); uniform error envelope.
* Ingestion: per-source API keys (sha256 at rest, rotatable), 5 MiB body / 5,000 events / 32 KiB
  per record limits, strict parsers. Rejects are returned *and* stored in the DLQ.
* IPs validated (`ipaddress` + Postgres `INET`); search inputs length-capped; `LIKE` wildcards
  stripped; ORM-bound parameters everywhere (no string-built SQL with user input).
* `X-Forwarded-For` is only accepted if it parses as an IP; only trust it behind your ingress.
* Model artifacts are **sha256-verified before unpickling** (joblib can execute code, so tampering
  is refused; there's a test for this). Training dataset paths must live inside the dataset folder.

## Sensitive data masking

Before storage, `mask_sensitive` redacts `password=`/`token=`/`secret=`/`api_key=` values,
`Authorization: Bearer/Basic` headers and card-number-like digit runs in descriptions, fields
and the raw copy. JSON keys named password/secret/token/api_key/authorization are replaced with `***`.

## HTTP hardening

CSP `default-src 'none'` on the API, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy:
no-referrer`, COOP, `Cache-Control: no-store`, HSTS in production; strict CORS allow-list;
Redis fixed-window rate limiting (300/min per IP, 10/min on login/MFA/register; fails open with
a metric if Redis is down so monitoring isn't lost).

## Audit logging

`audit_logs` is **append-only, enforced by a database trigger** (UPDATE/DELETE raise). It records
logins (success/denied), refresh-token reuse, every authorization denial, and all
alert/incident/rule/model/user/source/intel/export/maintenance actions, with actor, IP and details.
The retention purge disables the trigger only inside its own transaction and audits its own run.

## Secrets and encryption

* Secrets come only from the environment (`SENTINELX_*`); `.env` is git-ignored; the k8s example
  uses a Secret / External Secrets Operator. Threat-feed API keys are referenced by env-var
  *name* (`api_key_secret_ref`), never stored.
* **In transit:** TLS at the ingress (cert-manager); `sslmode=require` for Postgres, `rediss://`
  and TLS to Kafka/OpenSearch in the k8s config. Local Compose is plaintext, bound to 127.0.0.1.
* **At rest:** MFA seeds encrypted; tokens and keys hashed; disk encryption is delegated to the
  managed database / volume layer.

## Containers / Kubernetes

Non-root UID 10001, read-only root filesystem, all capabilities dropped, seccomp RuntimeDefault,
`restricted` Pod Security, default-deny NetworkPolicies (only ingress → API/web, Prometheus →
metrics, backend → internal ML).

## Known gaps (honest list)

* The refresh token lives in `sessionStorage` (XSS-exposed). Production hardening: an HttpOnly
  SameSite=Strict cookie plus CSRF token.
* No SSO (OIDC/SAML) and no WebAuthn yet.
* No column-level encryption of event payloads.
* No external penetration test has been performed. Security testing so far is the automated
  suite (auth, RBAC, tenancy, validation, tamper checks), so **enterprise readiness is not claimed**.
