"""Notification Service (Phase 15): policy-driven in-app + email notifications.

Policies live in organizations.settings["notification_policies"]:
  {"kind": "alert.created", "min_severity": "high", "roles": [...], "channels": ["in_app","email"]}
In-app rows are delivered immediately (and pushed live). Email rows start `pending` and are
sent by the scheduler worker (`deliver_pending_emails`), or `skipped` if SMTP isn't configured.
"""
import logging
import smtplib
import uuid
from email.message import EmailMessage

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core import metrics
from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import SessionLocal, get_db
from app.core.deps import Principal, get_principal, require
from app.core.security import utcnow
from app.models import Notification, Organization, Role, User
from app.services.parsers import SEV_ORDER, sev_at_least
from app.services.realtime import emit

log = logging.getLogger("sentinelx.notifications")
router = APIRouter(prefix="/api/v1/notifications", tags=["notifications"])

KINDS = ["alert.created", "alert.escalated", "alert.assigned", "incident.assigned", "incident.escalated",
         "incident.action_requested", "source.failure", "model.monitoring"]
RESPONDERS = ["soc_analyst", "security_investigator", "security_admin"]
DEFAULT_POLICIES = [
    {"kind": "alert.created", "min_severity": "high", "roles": RESPONDERS, "channels": ["in_app"]},
    {"kind": "alert.created", "min_severity": "critical", "roles": RESPONDERS, "channels": ["email"]},
    {"kind": "alert.escalated", "min_severity": "medium", "roles": ["security_investigator", "security_admin"],
     "channels": ["in_app", "email"]},
    {"kind": "incident.escalated", "min_severity": "medium", "roles": ["security_admin", "security_investigator"],
     "channels": ["in_app", "email"]},
    {"kind": "incident.action_requested", "min_severity": "informational", "roles": ["security_admin"],
     "channels": ["in_app", "email"]},
    {"kind": "source.failure", "min_severity": "informational", "roles": ["security_admin", "super_admin"],
     "channels": ["in_app", "email"]},
    {"kind": "model.monitoring", "min_severity": "informational", "roles": ["security_admin", "super_admin"],
     "channels": ["in_app", "email"]},
]
DIRECT_CHANNELS = ["in_app", "email"]


def _create(db: Session, org_id, user_ids, channels, kind, severity, title, body, link, dedup) -> int:
    email_status = "pending" if get_settings().smtp_host else "skipped"
    rows = [{"id": uuid.uuid4(), "organization_id": org_id, "recipient_id": uid, "channel": ch, "kind": kind,
             "severity": severity, "title": title[:255], "body": body[:4000], "link": link, "dedup_key": dedup[:128],
             "delivery_status": "sent" if ch == "in_app" else email_status} for uid in set(user_ids) for ch in channels]
    if not rows:
        return 0
    res = db.execute(insert(Notification).values(rows).on_conflict_do_nothing(constraint="uq_notifications_dedup")
                     .returning(Notification.recipient_id, Notification.channel))
    created = res.all()
    for uid, ch in created:
        metrics.NOTIFICATIONS.labels(ch.value if hasattr(ch, "value") else ch,
                                     "sent" if ch == "in_app" else email_status).inc()
        if str(getattr(ch, "value", ch)) == "in_app":
            emit(str(org_id), "notification", {"recipient_id": str(uid), "kind": kind, "title": title,
                                               "severity": severity, "link": link})
    return len(created)


def notify_users(db: Session, org_id, user_ids: list, kind: str, severity: str, title: str, body: str,
                 link: str | None, dedup: str) -> int:
    return _create(db, org_id, user_ids, DIRECT_CHANNELS, kind, severity, title, body, link, dedup)


def policies_for(db: Session, org_id) -> list[dict]:
    org = db.get(Organization, org_id)
    return (org.settings or {}).get("notification_policies", DEFAULT_POLICIES)


def notify_policy(db: Session, org_id, kind: str, severity: str, title: str, body: str, link: str | None,
                  dedup: str) -> int:
    n = 0
    for pol in policies_for(db, org_id):
        if pol["kind"] != kind or not sev_at_least(severity, pol.get("min_severity", "informational")):
            continue
        users = db.scalars(select(User.id).join(Role).where(User.organization_id == org_id, User.is_active,
                                                            Role.name.in_(pol["roles"]))).all()
        n += _create(db, org_id, users, pol["channels"], kind, severity, title, body, link, dedup)
    return n


def handle_alert(env: dict) -> None:
    org = uuid.UUID(env["org"])
    with SessionLocal() as db:
        for a in env["items"]:
            if a.get("is_new"):
                notify_policy(db, org, "alert.created", a["severity"], f"[{a['severity'].upper()}] ALR-{a['short_id']}",
                              a["title"], f"/alerts/{a['id']}", f"alert-created:{a['id']}")
        db.commit()


def handle_incident(env: dict) -> None:
    org = uuid.UUID(env["org"])
    with SessionLocal() as db:
        for i in env["items"]:
            escalated = i["action"] == "status:containment" or (
                i["action"] == "created" and sev_at_least(i["severity"], "high"))
            if escalated:
                notify_policy(db, org, "incident.escalated", i["severity"],
                              f"INC-{i['short_id']} {i['status'].upper()}", i["title"], f"/incidents/{i['id']}",
                              f"incident-esc:{i['id']}:{i['action']}")
        db.commit()


def deliver_pending_emails(limit: int = 100) -> dict:
    s = get_settings()
    if not s.smtp_host:
        return {"sent": 0, "failed": 0}
    sent = failed = 0
    with SessionLocal() as db:
        rows = db.execute(select(Notification, User.email).join(User, User.id == Notification.recipient_id)
                          .where(Notification.channel == "email", Notification.delivery_status == "pending",
                                 Notification.attempts < 5).limit(limit).with_for_update(skip_locked=True)).all()
        if not rows:
            return {"sent": 0, "failed": 0}
        try:
            smtp = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15)
            smtp.starttls()
            if s.smtp_user:
                smtp.login(s.smtp_user, s.smtp_password or "")
        except Exception:
            log.exception("SMTP connection failed")
            for n, _ in rows:
                n.attempts += 1
            db.commit()
            return {"sent": 0, "failed": len(rows)}
        for n, to in rows:
            msg = EmailMessage()
            msg["Subject"], msg["From"], msg["To"] = f"[SENTINELX] {n.title}", s.smtp_from, to
            msg.set_content(f"{n.body}\n\nOpen: {s.public_url}{n.link or ''}\n\n"
                            f"You receive this because of your organization's SENTINELX notification policy.")
            n.attempts += 1
            try:
                smtp.send_message(msg)
                n.delivery_status = "sent"
                sent += 1
            except Exception:
                n.delivery_status = "failed" if n.attempts >= 5 else "pending"
                failed += 1
            metrics.NOTIFICATIONS.labels("email", n.delivery_status).inc()
        smtp.quit()
        db.commit()
    return {"sent": sent, "failed": failed}


# ---------------------------------------------------------------- API
class PolicyIn(BaseModel):
    kind: str
    min_severity: str = Field("informational", pattern="^(critical|high|medium|low|informational)$")
    roles: list[str] = Field(min_length=1)
    channels: list[str] = Field(min_length=1)


@router.get("")
def mine(unread: bool = False, limit: int = 50, p: Principal = Depends(get_principal),
         db: Session = Depends(get_db)) -> dict:
    q = select(Notification).where(Notification.recipient_id == p.user_id, Notification.channel == "in_app")
    if unread:
        q = q.where(Notification.read_at.is_(None))
    rows = db.scalars(q.order_by(Notification.created_at.desc()).limit(min(limit, 200)))
    count = db.scalar(select(func.count()).select_from(Notification).where(
        Notification.recipient_id == p.user_id, Notification.channel == "in_app", Notification.read_at.is_(None)))
    return {"unread": count, "items": [{"id": str(n.id), "kind": n.kind, "severity": n.severity.value,
                                        "title": n.title, "body": n.body, "link": n.link,
                                        "created_at": n.created_at.isoformat(),
                                        "read_at": n.read_at.isoformat() if n.read_at else None} for n in rows]}


@router.post("/{notification_id}/read")
def mark_read(notification_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    n = db.get(Notification, notification_id)
    if not n or n.recipient_id != p.user_id:
        raise HTTPException(404, "Notification not found")
    n.read_at = n.read_at or utcnow()
    db.commit()
    return {"read": True}


@router.post("/read-all")
def read_all(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    db.execute(update(Notification).where(Notification.recipient_id == p.user_id, Notification.read_at.is_(None))
               .values(read_at=utcnow()))
    db.commit()
    return {"read": True}


@router.get("/policies")
def get_policies(p: Principal = Depends(require("org:admin")), db: Session = Depends(get_db)) -> dict:
    return {"policies": policies_for(db, p.org_id), "kinds": KINDS, "severities": SEV_ORDER[::-1],
            "channels": ["in_app", "email"], "email_configured": bool(get_settings().smtp_host)}


@router.put("/policies")
def put_policies(body: list[PolicyIn], p: Principal = Depends(require("org:admin")), db: Session = Depends(get_db)):
    roles = set(db.scalars(select(Role.name)))
    for pol in body:
        if pol.kind not in KINDS:
            raise HTTPException(400, f"Unknown kind {pol.kind}")
        if not set(pol.roles) <= roles:
            raise HTTPException(400, f"Unknown role in {pol.roles}")
        if not set(pol.channels) <= {"in_app", "email"}:
            raise HTTPException(400, "channels must be in_app and/or email")
    org = db.get(Organization, p.org_id)
    org.settings = {**(org.settings or {}), "notification_policies": [x.model_dump() for x in body]}
    audit(db, p, "notifications.policies_update", "organization", org.id, details={"count": len(body)})
    db.commit()
    return {"policies": org.settings["notification_policies"]}
