"""Administrator Service (Phase 14): users, roles, sources, rules, organization settings,
audit logs, dead letters, system health and maintenance."""
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, EmailStr, Field, HttpUrl, field_validator
from sqlalchemy import and_, func, select, text
from sqlalchemy.orm import Session

from app.bus import T, get_bus
from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, get_redis, require
from app.core.security import hash_password, sha256_hex, utcnow, validate_password_strength
from app.models import (AuditLog, DeadLetter, DetectionModel, DetectionRule, ModelVersion, Organization, Permission,
                        Role, SecurityEvent, SecuritySource, User)
from app.models.base import RuleType, Severity, SourceType
from app.services.auth import user_out
from app.services.detection import invalidate_rules, validate_definition

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


# ---------------------------------------------------------------- users
class UserIn(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=200)
    role: str
    password: str

    @field_validator("password")
    @classmethod
    def strong(cls, v):
        validate_password_strength(v)
        return v


class UserPatch(BaseModel):
    full_name: str | None = Field(None, min_length=1, max_length=200)
    role: str | None = None
    is_active: bool | None = None


def _role(db: Session, p: Principal, name: str) -> Role:
    r = db.scalar(select(Role).where(Role.name == name,
                                     (Role.organization_id.is_(None)) | (Role.organization_id == p.org_id)))
    if not r:
        raise HTTPException(400, f"Unknown role {name}")
    if r.name == "super_admin" and p.role != "super_admin":
        raise HTTPException(403, "Only a Super Administrator can grant super_admin")
    if not {x.code for x in r.permissions} <= p.permissions:
        raise HTTPException(403, "You cannot grant a role with permissions you don't have")
    return r


def _user(db: Session, p: Principal, user_id: uuid.UUID) -> User:
    u = db.get(User, user_id)
    if not u or u.organization_id != p.org_id:
        raise HTTPException(404, "User not found")
    return u


@router.get("/users")
def list_users(p: Principal = Depends(require("users:read")), db: Session = Depends(get_db)) -> list[dict]:
    return [user_out(u) | {"locked_until": u.locked_until.isoformat() if u.locked_until else None,
                           "failed_login_count": u.failed_login_count}
            for u in db.scalars(select(User).where(User.organization_id == p.org_id).order_by(User.full_name))]


@router.post("/users", status_code=201)
def create_user(body: UserIn, p: Principal = Depends(require("users:write")), db: Session = Depends(get_db)):
    role = _role(db, p, body.role)
    if db.scalar(select(User).where(User.organization_id == p.org_id, func.lower(User.email) == body.email.lower())):
        raise HTTPException(409, "A user with this email already exists")
    u = User(organization_id=p.org_id, email=body.email.lower(), full_name=body.full_name,
             password_hash=hash_password(body.password), role_id=role.id)
    db.add(u)
    db.flush()
    audit(db, p, "user.create", "user", u.id, details={"email": u.email, "role": role.name})
    db.commit()
    return user_out(u)


@router.patch("/users/{user_id}")
def update_user(user_id: uuid.UUID, body: UserPatch, p: Principal = Depends(require("users:write")),
                db: Session = Depends(get_db)):
    u = _user(db, p, user_id)
    changes = {}
    if body.role and body.role != u.role.name:
        if u.id == p.user_id:
            raise HTTPException(400, "You cannot change your own role")
        if u.role.name == "super_admin" and p.role != "super_admin":
            raise HTTPException(403, "Only a Super Administrator can change a Super Administrator")
        u.role_id = _role(db, p, body.role).id
        changes["role"] = body.role
    if body.is_active is not None and body.is_active != u.is_active:
        if u.id == p.user_id:
            raise HTTPException(400, "You cannot deactivate yourself")
        u.is_active = body.is_active
        changes["is_active"] = body.is_active
        if not body.is_active:
            for s in u.sessions:
                if s.revoked_at is None:
                    s.revoked_at, s.revoked_reason = utcnow(), "account_disabled"
    if body.full_name:
        u.full_name = body.full_name
        changes["full_name"] = body.full_name
    audit(db, p, "user.update", "user", u.id, details=changes)
    db.commit()
    db.refresh(u)
    return user_out(u)


@router.post("/users/{user_id}/unlock")
def unlock(user_id: uuid.UUID, p: Principal = Depends(require("users:write")), db: Session = Depends(get_db)):
    u = _user(db, p, user_id)
    u.locked_until, u.failed_login_count = None, 0
    audit(db, p, "user.unlock", "user", u.id)
    db.commit()
    return {"unlocked": True}


@router.post("/users/{user_id}/reset-mfa")
def reset_mfa(user_id: uuid.UUID, p: Principal = Depends(require("users:write")), db: Session = Depends(get_db)):
    u = _user(db, p, user_id)
    u.mfa_enabled, u.mfa_secret_encrypted = False, None
    audit(db, p, "user.reset_mfa", "user", u.id)
    db.commit()
    return {"mfa_enabled": False}


# ---------------------------------------------------------------- roles
class RoleIn(BaseModel):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    description: str = Field("", max_length=255)
    permissions: list[str]


@router.get("/roles")
def list_roles(p: Principal = Depends(require("users:read")), db: Session = Depends(get_db)) -> list[dict]:
    counts = dict(db.execute(select(User.role_id, func.count()).where(User.organization_id == p.org_id)
                             .group_by(User.role_id)).all())
    roles = db.scalars(select(Role).where((Role.organization_id.is_(None)) | (Role.organization_id == p.org_id))
                       .order_by(Role.is_system.desc(), Role.name))
    return [{"id": str(r.id), "name": r.name, "description": r.description, "is_system": r.is_system,
             "permissions": sorted(x.code for x in r.permissions), "users": counts.get(r.id, 0)} for r in roles]


@router.get("/permissions")
def list_permissions(p: Principal = Depends(require("users:read")), db: Session = Depends(get_db)) -> list[dict]:
    return [{"code": x.code, "description": x.description} for x in db.scalars(select(Permission).order_by(Permission.code))]


def _perms(db: Session, p: Principal, codes: list[str]) -> list[Permission]:
    perms = db.scalars(select(Permission).where(Permission.code.in_(codes))).all()
    if len(perms) != len(set(codes)):
        raise HTTPException(400, "Unknown permission code")
    if not set(codes) <= p.permissions:
        raise HTTPException(403, "You cannot grant permissions you don't have")
    if "system:admin" in codes:
        raise HTTPException(403, "system:admin is reserved for the super_admin role")
    return list(perms)


@router.post("/roles", status_code=201)
def create_role(body: RoleIn, p: Principal = Depends(require("roles:write")), db: Session = Depends(get_db)):
    if db.scalar(select(Role).where(Role.name == body.name,
                                    (Role.organization_id.is_(None)) | (Role.organization_id == p.org_id))):
        raise HTTPException(409, "Role name already exists")
    r = Role(organization_id=p.org_id, name=body.name, description=body.description,
             permissions=_perms(db, p, body.permissions))
    db.add(r)
    db.flush()
    audit(db, p, "role.create", "role", r.id, details={"permissions": body.permissions})
    db.commit()
    return {"id": str(r.id), "name": r.name}


@router.put("/roles/{role_id}")
def update_role(role_id: uuid.UUID, body: RoleIn, p: Principal = Depends(require("roles:write")),
                db: Session = Depends(get_db)):
    r = db.get(Role, role_id)
    if not r or r.organization_id != p.org_id or r.is_system:
        raise HTTPException(404, "Custom role not found (system roles are read-only)")
    r.description, r.permissions = body.description, _perms(db, p, body.permissions)
    audit(db, p, "role.update", "role", r.id, details={"permissions": body.permissions})
    db.commit()
    return {"id": str(r.id), "name": r.name}


# ---------------------------------------------------------------- sources
class SourceIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    source_type: SourceType
    hostname: str | None = Field(None, max_length=255)
    description: str = Field("", max_length=500)
    expected_interval_seconds: int = Field(300, ge=10, le=86400 * 7)


class SourcePatch(BaseModel):
    name: str | None = Field(None, min_length=2, max_length=120)
    hostname: str | None = Field(None, max_length=255)
    description: str | None = Field(None, max_length=500)
    expected_interval_seconds: int | None = Field(None, ge=10, le=86400 * 7)
    is_enabled: bool | None = None


def source_out(s: SecuritySource, events_24h: int | None = None) -> dict:
    return {"id": str(s.id), "name": s.name, "source_type": s.source_type.value, "is_enabled": s.is_enabled,
            "health": s.health.value, "last_event_at": s.last_event_at.isoformat() if s.last_event_at else None,
            "expected_interval_seconds": s.expected_interval_seconds, "hostname": (s.config or {}).get("hostname"),
            "description": (s.config or {}).get("description", ""), "events_24h": events_24h,
            "created_at": s.created_at.isoformat()}


def _source(db, p, sid) -> SecuritySource:
    s = db.get(SecuritySource, sid)
    if not s or s.organization_id != p.org_id:
        raise HTTPException(404, "Source not found")
    return s


@router.get("/sources")
def list_sources(p: Principal = Depends(require("sources:read")), db: Session = Depends(get_db)) -> list[dict]:
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    counts = dict(db.execute(select(SecurityEvent.source_id, func.count()).where(
        SecurityEvent.organization_id == p.org_id, SecurityEvent.ingested_at >= since)
        .group_by(SecurityEvent.source_id)).all())
    return [source_out(s, counts.get(s.id, 0)) for s in db.scalars(
        select(SecuritySource).where(SecuritySource.organization_id == p.org_id).order_by(SecuritySource.name))]


@router.post("/sources", status_code=201)
def create_source(body: SourceIn, p: Principal = Depends(require("sources:write")), db: Session = Depends(get_db)):
    key = "sxk_" + secrets.token_urlsafe(32)
    s = SecuritySource(organization_id=p.org_id, name=body.name, source_type=body.source_type,
                       ingest_key_hash=sha256_hex(key), expected_interval_seconds=body.expected_interval_seconds,
                       config={"hostname": body.hostname, "description": body.description})
    db.add(s)
    db.flush()
    audit(db, p, "source.create", "security_source", s.id, details={"name": s.name, "type": s.source_type.value})
    db.commit()
    return source_out(s, 0) | {"ingest_key": key, "note": "Store this key now; it is shown only once."}


@router.patch("/sources/{source_id}")
def update_source(source_id: uuid.UUID, body: SourcePatch, p: Principal = Depends(require("sources:write")),
                  db: Session = Depends(get_db)):
    s = _source(db, p, source_id)
    ch = body.model_dump(exclude_none=True)
    for k in ("name", "expected_interval_seconds", "is_enabled"):
        if k in ch:
            setattr(s, k, ch[k])
    cfg = dict(s.config or {})
    for k in ("hostname", "description"):
        if k in ch:
            cfg[k] = ch[k]
    s.config = cfg
    audit(db, p, "source.update", "security_source", s.id, details=ch)
    db.commit()
    return source_out(s)


@router.post("/sources/{source_id}/rotate-key")
def rotate_key(source_id: uuid.UUID, p: Principal = Depends(require("sources:write")), db: Session = Depends(get_db)):
    s = _source(db, p, source_id)
    key = "sxk_" + secrets.token_urlsafe(32)
    s.ingest_key_hash = sha256_hex(key)
    audit(db, p, "source.rotate_key", "security_source", s.id)
    db.commit()
    return {"ingest_key": key, "note": "The previous key stopped working immediately."}


# ---------------------------------------------------------------- rules
class RuleIn(BaseModel):
    key: str = Field(pattern=r"^[a-z0-9_.]{3,80}$")
    name: str = Field(min_length=3, max_length=160)
    description: str = Field("", max_length=2000)
    rule_type: RuleType
    severity: Severity
    definition: dict
    mitre_techniques: list[str] = Field(default_factory=list, max_length=20)
    suppression_window_seconds: int = Field(900, ge=0, le=86400 * 7)
    detection_model_id: uuid.UUID | None = None
    is_enabled: bool = True


def rule_out(r: DetectionRule, alerts_7d: int | None = None) -> dict:
    return {"id": str(r.id), "key": r.key, "name": r.name, "description": r.description,
            "rule_type": r.rule_type.value, "severity": r.severity.value, "definition": r.definition,
            "mitre_techniques": r.mitre_techniques, "is_enabled": r.is_enabled, "version": r.version,
            "suppression_window_seconds": r.suppression_window_seconds,
            "detection_model_id": str(r.detection_model_id) if r.detection_model_id else None, "tuning": r.tuning,
            "alerts_7d": alerts_7d, "updated_at": r.updated_at.isoformat()}


def _rule(db, p, rid) -> DetectionRule:
    r = db.get(DetectionRule, rid)
    if not r or r.organization_id != p.org_id:
        raise HTTPException(404, "Rule not found")
    return r


def _check_rule(db: Session, p: Principal, body: RuleIn) -> None:
    try:
        validate_definition(body.rule_type.value, body.definition)
    except (ValueError, KeyError, TypeError) as e:
        raise HTTPException(400, f"Invalid definition: {e}")
    if body.rule_type == RuleType.ML:
        m = db.get(DetectionModel, body.detection_model_id) if body.detection_model_id else None
        if not m or m.organization_id != p.org_id:
            raise HTTPException(400, "ML rules need a detection_model_id from your organization")


@router.get("/rules")
def list_rules(p: Principal = Depends(require("rules:read")), db: Session = Depends(get_db)) -> list[dict]:
    from app.models import Alert
    since = datetime.now(timezone.utc) - timedelta(days=7)
    counts = dict(db.execute(select(Alert.rule_id, func.count()).where(Alert.organization_id == p.org_id,
                                                                       Alert.created_at >= since)
                             .group_by(Alert.rule_id)).all())
    return [rule_out(r, counts.get(r.id, 0)) for r in db.scalars(
        select(DetectionRule).where(DetectionRule.organization_id == p.org_id).order_by(DetectionRule.key))]


@router.post("/rules", status_code=201)
def create_rule(body: RuleIn, p: Principal = Depends(require("rules:write")), db: Session = Depends(get_db)):
    _check_rule(db, p, body)
    if db.scalar(select(DetectionRule).where(DetectionRule.organization_id == p.org_id, DetectionRule.key == body.key)):
        raise HTTPException(409, "Rule key already exists")
    r = DetectionRule(organization_id=p.org_id, **body.model_dump())
    db.add(r)
    db.flush()
    audit(db, p, "rule.create", "detection_rule", r.id, details={"key": r.key})
    db.commit()
    invalidate_rules(str(p.org_id))
    return rule_out(r)


@router.put("/rules/{rule_id}")
def update_rule(rule_id: uuid.UUID, body: RuleIn, p: Principal = Depends(require("rules:write")),
                db: Session = Depends(get_db)):
    r = _rule(db, p, rule_id)
    _check_rule(db, p, body)
    if body.key != r.key:
        raise HTTPException(400, "Rule key is immutable; create a new rule instead")
    before = rule_out(r)
    for k, v in body.model_dump().items():
        setattr(r, k, v)
    r.version += 1
    audit(db, p, "rule.update", "detection_rule", r.id,
          details={"version": r.version, "before": {k: before[k] for k in ("definition", "severity", "is_enabled")}})
    db.commit()
    invalidate_rules(str(p.org_id))
    return rule_out(r)


@router.post("/rules/{rule_id}/toggle")
def toggle_rule(rule_id: uuid.UUID, p: Principal = Depends(require("rules:write")), db: Session = Depends(get_db)):
    r = _rule(db, p, rule_id)
    r.is_enabled = not r.is_enabled
    audit(db, p, "rule.toggle", "detection_rule", r.id, details={"enabled": r.is_enabled})
    db.commit()
    invalidate_rules(str(p.org_id))
    return rule_out(r)


@router.post("/rules/{rule_id}/apply-suggestion")
def apply_suggestion(rule_id: uuid.UUID, p: Principal = Depends(require("rules:write")), db: Session = Depends(get_db)):
    """Analyst feedback produced a threshold suggestion; an admin applies it explicitly."""
    r = _rule(db, p, rule_id)
    sug = (r.tuning or {}).get("suggestion")
    if not sug:
        raise HTTPException(404, "No pending suggestion")
    old = r.definition.get("threshold")
    r.definition = {**r.definition, "threshold": sug["threshold"]}
    r.tuning = {**r.tuning, "suggestion": None, "applied": (r.tuning.get("applied") or []) + [
        {**sug, "applied_at": utcnow().isoformat(), "applied_by": p.email}]}
    r.version += 1
    audit(db, p, "rule.apply_suggestion", "detection_rule", r.id, details={"from": old, "to": sug["threshold"]})
    db.commit()
    invalidate_rules(str(p.org_id))
    return rule_out(r)


# ---------------------------------------------------------------- organization
class OrgPatch(BaseModel):
    name: str | None = Field(None, min_length=2, max_length=200)
    response_webhook_url: HttpUrl | None = None


@router.get("/organization")
def get_org(p: Principal = Depends(require("org:admin")), db: Session = Depends(get_db)) -> dict:
    o = db.get(Organization, p.org_id)
    s = get_settings()
    return {"id": str(o.id), "name": o.name, "slug": o.slug,
            "response_webhook_url": (o.settings or {}).get("response_webhook_url"),
            "retention_days": {"raw_events": s.raw_event_retention_days, "evidence": s.evidence_retention_days,
                               "audit_logs": s.audit_log_retention_days}}


@router.patch("/organization")
def patch_org(body: OrgPatch, p: Principal = Depends(require("org:admin")), db: Session = Depends(get_db)) -> dict:
    o = db.get(Organization, p.org_id)
    if body.name:
        o.name = body.name
    if body.response_webhook_url is not None:
        o.settings = {**(o.settings or {}), "response_webhook_url": str(body.response_webhook_url)}
    audit(db, p, "org.update", "organization", o.id, details=body.model_dump(mode="json", exclude_none=True))
    db.commit()
    return get_org(p, db)


# ---------------------------------------------------------------- audit
@router.get("/audit")
def audit_logs(p: Principal = Depends(require("audit:read")), db: Session = Depends(get_db),
               action: str | None = None, actor: uuid.UUID | None = None, outcome: str | None = None,
               resource_type: str | None = None, start: datetime | None = None, end: datetime | None = None,
               limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    conds = [AuditLog.organization_id == p.org_id]
    if action:
        conds.append(AuditLog.action.ilike(f"{action}%"))
    if actor:
        conds.append(AuditLog.actor_user_id == actor)
    if outcome:
        conds.append(AuditLog.outcome == outcome)
    if resource_type:
        conds.append(AuditLog.resource_type == resource_type)
    if start:
        conds.append(AuditLog.occurred_at >= start)
    if end:
        conds.append(AuditLog.occurred_at <= end)
    users = {u.id: u.email for u in db.scalars(select(User).where(User.organization_id == p.org_id))}
    total = db.scalar(select(func.count()).select_from(AuditLog).where(and_(*conds)))
    rows = db.scalars(select(AuditLog).where(and_(*conds)).order_by(AuditLog.occurred_at.desc(), AuditLog.id.desc())
                      .limit(limit).offset(offset))
    return {"total": total, "items": [{"id": a.id, "occurred_at": a.occurred_at.isoformat(), "action": a.action,
                                       "actor": users.get(a.actor_user_id), "resource_type": a.resource_type,
                                       "resource_id": a.resource_id, "outcome": a.outcome,
                                       "ip": str(a.ip_address) if a.ip_address else None, "details": a.details}
                                      for a in rows]}


# ---------------------------------------------------------------- dead letters
@router.get("/dead-letters")
def dead_letters(p: Principal = Depends(require("sources:read")), db: Session = Depends(get_db),
                 status: str = Query("pending", pattern="^(pending|replayed|dismissed|all)$"),
                 limit: int = Query(50, ge=1, le=200)) -> dict:
    conds = [DeadLetter.organization_id == p.org_id]
    if status != "all":
        conds.append(DeadLetter.status == status)
    total = db.scalar(select(func.count()).select_from(DeadLetter).where(and_(*conds)))
    rows = db.scalars(select(DeadLetter).where(and_(*conds)).order_by(DeadLetter.failed_at.desc()).limit(limit))
    return {"total": total, "items": [{"id": str(d.id), "topic": d.topic, "handler": d.handler,
                                       "error_type": d.error_type, "error_message": d.error_message,
                                       "attempts": d.attempts, "status": d.status, "failed_at": d.failed_at.isoformat(),
                                       "items": len(d.payload.get("items", [])),
                                       "preview": str(d.payload.get("items", [])[:2])[:600]} for d in rows]}


@router.post("/dead-letters/{dl_id}/{action}")
def dead_letter_action(dl_id: uuid.UUID, action: str, p: Principal = Depends(require("sources:write")),
                       db: Session = Depends(get_db)):
    d = db.get(DeadLetter, dl_id)
    if not d or d.organization_id != p.org_id:
        raise HTTPException(404, "Dead letter not found")
    if action == "replay":
        if d.topic not in T.ALL:
            raise HTTPException(400, "Validation rejects can't be replayed; fix the source and resend")
        d.status, d.replayed_at = "replayed", utcnow()
        db.commit()
        get_bus().publish(d.topic, d.payload)
    elif action == "dismiss":
        d.status = "dismissed"
    else:
        raise HTTPException(400, "action must be replay or dismiss")
    audit(db, p, f"dlq.{action}", "dead_letter", d.id, details={"topic": d.topic})
    db.commit()
    return {"status": d.status}


# ---------------------------------------------------------------- health / maintenance
@router.get("/health")
def system_health(p: Principal = Depends(require("sources:read")), db: Session = Depends(get_db)) -> dict:
    s = get_settings()
    out: dict = {"bus": s.bus, "opensearch_enabled": s.opensearch_enabled, "components": {}}

    def check(name, fn):
        t = time.perf_counter()
        try:
            detail = fn()
            out["components"][name] = {"status": "up", "latency_ms": round((time.perf_counter() - t) * 1000, 1),
                                       **(detail or {})}
        except Exception as e:
            out["components"][name] = {"status": "down", "error": f"{type(e).__name__}: {str(e)[:200]}"}

    check("postgres", lambda: {"schema": db.execute(text("SELECT version_num FROM alembic_version")).scalar()})
    check("redis", lambda: {"ping": get_redis().ping()})
    if s.bus == "kafka":
        def kafka():
            lag = {k: int(v) for k, v in (get_redis().hgetall("sx:kafka:lag") or {}).items()}
            from kafka import KafkaAdminClient
            admin = KafkaAdminClient(bootstrap_servers=s.kafka_bootstrap, request_timeout_ms=3000)
            topics = admin.list_topics()
            admin.close()
            return {"topics": len(topics), "consumer_lag": lag}
        check("kafka", kafka)
    if s.opensearch_enabled:
        from app.services.search import os_client
        check("opensearch", lambda: {"cluster": os_client().cluster.health()["status"]})
    out["sources"] = dict(db.execute(select(SecuritySource.health, func.count()).where(
        SecuritySource.organization_id == p.org_id, SecuritySource.is_enabled).group_by(SecuritySource.health)).all())
    out["sources"] = {k.value: v for k, v in out["sources"].items()}
    out["dead_letters_pending"] = db.scalar(select(func.count()).select_from(DeadLetter).where(
        DeadLetter.organization_id == p.org_id, DeadLetter.status == "pending"))
    out["models_in_production"] = db.scalar(select(func.count()).select_from(ModelVersion).join(DetectionModel).where(
        DetectionModel.organization_id == p.org_id, ModelVersion.stage == "production"))
    workers = get_redis().hgetall("sx:workers") or {}
    now = time.time()
    out["workers"] = {k: {"last_heartbeat_s_ago": round(now - float(v), 1)} for k, v in workers.items()}
    out["status"] = "ok" if all(c["status"] == "up" for c in out["components"].values()) else "degraded"
    return out


@router.post("/maintenance/{job}")
def run_job(job: str, p: Principal = Depends(require("org:admin")), db: Session = Depends(get_db)) -> dict:
    from app.jobs import JOBS
    if job not in JOBS:
        raise HTTPException(404, f"Unknown job. Available: {', '.join(JOBS)}")
    if job == "retention" and not p.can("system:admin"):
        raise HTTPException(403, "Retention purge requires system:admin")
    res = JOBS[job][0]()
    audit(db, p, "maintenance.run", "job", job, details=res)
    db.commit()
    return res
