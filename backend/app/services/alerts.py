"""Alert Management Service (Phase 10).

Suspicious activity -> (advisory-locked) lookup of an open alert with the same correlation key
-> merge (suppression) or create -> evidence links -> risk score with an itemized explanation
-> threat.alerts + live push.

`detector_confidence` is the detector's confidence in its own signal (rule: 1.0 when its
threshold is met; ML: model probability or the empirical percentile versus normal traffic).
It is NOT the probability that an attack occurred, and the API says so in every alert.
"""
import math
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.bus import T, envelope, get_bus
from app.core import metrics
from app.core.audit import audit
from app.core.db import SessionLocal, get_db
from app.core.deps import Principal, require
from app.models import (Alert, AlertEvent, DetectionRule, Incident, ModelVersion, OrgCounter, SecurityEvent, User)
from app.models.base import AlertStatus, Severity
from app.services.parsers import SEV_ORDER
from app.services.realtime import emit

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])

CONFIDENCE_NOTE = ("detector_confidence is how strongly the detector's own signal fired; "
                   "it is not the probability that an attack occurred.")
BASE_RISK = {"critical": 85, "high": 65, "medium": 45, "low": 25, "informational": 10}
OPEN_STATES = ("new", "acknowledged", "investigating", "escalated")
TRANSITIONS = {
    "new": {"acknowledged", "investigating", "escalated", "resolved", "false_positive", "suppressed"},
    "acknowledged": {"investigating", "escalated", "resolved", "false_positive"},
    "investigating": {"escalated", "resolved", "false_positive"},
    "escalated": {"investigating", "resolved", "false_positive"},
    "resolved": {"investigating"},
    "false_positive": {"investigating"},
    "suppressed": {"new"},
}


def next_counter(db: Session, org_id: uuid.UUID, name: str) -> int:
    stmt = insert(OrgCounter).values(organization_id=org_id, name=name, value=1)
    stmt = stmt.on_conflict_do_update(index_elements=["organization_id", "name"],
                                      set_={"value": OrgCounter.value + 1}).returning(OrgCounter.value)
    return db.execute(stmt).scalar_one()


def score(severity: str, factors: dict, confidence: float | None, occurrences: int, intel: dict | None,
          other_rules_on_entity: int) -> tuple[int, list[dict]]:
    parts = [{"factor": "rule_severity", "points": BASE_RISK[severity], "detail": f"rule severity {severity}"}]
    obs, thr = factors.get("observed"), factors.get("threshold")
    if obs and thr and obs > thr:
        pts = min(10, round(3 * math.log2(obs / thr)))
        if pts:
            parts.append({"factor": "volume", "points": pts, "detail": f"{obs} observed vs threshold {thr}"})
    if confidence is not None and confidence > 0.5:
        parts.append({"factor": "detector_confidence", "points": round((confidence - 0.5) * 20),
                      "detail": f"detector confidence {confidence:.2f}"})
    if intel:
        pts = 15 if intel["reputation"] == "malicious" and intel["confidence"] >= 80 else \
            10 if intel["reputation"] == "malicious" else 6 if intel["reputation"] == "suspicious" else 0
        if pts:
            parts.append({"factor": "threat_intel", "points": pts,
                          "detail": f"{intel['source']}: {intel['reputation']} ({intel['confidence']}%)"})
    if occurrences > 1:
        parts.append({"factor": "recurrence", "points": min(5, occurrences - 1),
                      "detail": f"{occurrences} occurrences merged"})
    if other_rules_on_entity:
        parts.append({"factor": "multi_rule_correlation", "points": min(10, 5 * other_rules_on_entity),
                      "detail": f"{other_rules_on_entity} other rule(s) fired on this entity within 1h"})
    return max(0, min(100, sum(p["points"] for p in parts))), parts


def effective_severity(rule_sev: str, risk: int) -> str:
    band = "critical" if risk >= 85 else "high" if risk >= 65 else "medium" if risk >= 45 else \
        "low" if risk >= 20 else "informational"
    return max(rule_sev, band, key=SEV_ORDER.index)


def _hist(action: str, by: str | None = None, **kw) -> dict:
    return {"at": datetime.now(timezone.utc).isoformat(), "action": action, "by": by, **kw}


def _intel_for(org: str, entity_type: str, value: str) -> dict | None:
    if entity_type not in ("src_ip", "dst_ip"):
        return None
    try:
        from app.services.intel import lookup_many
        return lookup_many(org, {value}).get(value)
    except Exception:
        metrics.INTEL_UNAVAILABLE.inc()
        return None


def _link_events(db: Session, alert_id: uuid.UUID, org_id: uuid.UUID, ids: list[str]) -> None:
    valid = [uuid.UUID(i) for i in ids if i]
    if not valid:
        return
    existing = set(db.scalars(select(SecurityEvent.id).where(SecurityEvent.id.in_(valid),
                                                             SecurityEvent.organization_id == org_id)))
    rows = [{"alert_id": alert_id, "event_id": e, "role": "trigger"} for e in valid if e in existing]
    if rows:
        db.execute(insert(AlertEvent).values(rows).on_conflict_do_nothing())


def upsert_alert(org: str, act: dict) -> tuple[dict, bool]:
    org_id = uuid.UUID(org)
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        # Serialize concurrent activities for the same rule+entity across workers.
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"{org}|{act['correlation_key']}"})
        rule = db.get(DetectionRule, uuid.UUID(act["rule_id"]))
        window = timedelta(seconds=rule.suppression_window_seconds if rule else 900)
        existing = db.scalar(select(Alert).where(
            Alert.organization_id == org_id, Alert.correlation_key == act["correlation_key"],
            Alert.status.in_(OPEN_STATES))
            .order_by(Alert.created_at.desc()).limit(1))
        last_seen = datetime.fromisoformat(act["last_seen"])
        intel = _intel_for(org, act["entity_type"], act["entity_value"])
        if existing and (now - existing.last_seen_at <= window or last_seen - existing.last_seen_at <= window):
            existing.occurrence_count += 1
            existing.last_seen_at = max(existing.last_seen_at, last_seen)
            risk, parts = score(act["severity"], act["factors"], act.get("detector_confidence"),
                                existing.occurrence_count, intel, existing.explanation.get("other_rules", 0))
            existing.risk_score = max(existing.risk_score, risk)
            existing.severity = Severity(max(existing.severity.value, effective_severity(act["severity"], risk),
                                             key=SEV_ORDER.index))
            existing.explanation = {**existing.explanation, "latest_factors": act["factors"], "risk_breakdown": parts}
            existing.history = existing.history + [_hist("merged", factors=act["factors"])]
            _link_events(db, existing.id, org_id, act["event_ids"])
            db.commit()
            db.refresh(existing)
            metrics.ALERTS_SUPPRESSED.labels(act["rule_key"]).inc()
            return alert_summary(existing), False

        hour_ago = now - timedelta(hours=1)
        siblings = db.scalars(select(Alert).where(
            Alert.organization_id == org_id, Alert.entity_value == act["entity_value"],
            Alert.created_at >= hour_ago, Alert.rule_id != uuid.UUID(act["rule_id"]),
            Alert.status.in_(OPEN_STATES)).order_by(Alert.created_at)).all()
        other_rules = len({s.rule_id for s in siblings})
        risk, parts = score(act["severity"], act["factors"], act.get("detector_confidence"), 1, intel, other_rules)
        sev = effective_severity(act["severity"], risk)
        parent = siblings[0] if siblings else None
        alert = Alert(
            organization_id=org_id, short_id=next_counter(db, org_id, "alert"), rule_id=uuid.UUID(act["rule_id"]),
            rule_version=act["rule_version"],
            model_version_id=uuid.UUID(act["model_version_id"]) if act.get("model_version_id") else None,
            title=act["title"][:255], severity=Severity(sev), risk_score=risk,
            detector_confidence=act.get("detector_confidence") if act.get("detector_confidence") is not None else 1.0,
            explanation={"summary": act["title"], "rule": act["rule_name"], "rule_description": act["description"],
                         "factors": act["factors"], "risk_breakdown": parts, "intel": intel,
                         "mitre": act.get("mitre", []), "other_rules": other_rules,
                         "confidence_note": CONFIDENCE_NOTE},
            correlation_key=act["correlation_key"], entity_type=act["entity_type"], entity_value=act["entity_value"],
            category=act["category"], group_id=(parent.group_id or parent.id) if parent else None,
            first_seen_at=datetime.fromisoformat(act["first_seen"]), last_seen_at=last_seen,
            history=[_hist("created", rule=act["rule_key"])])
        db.add(alert)
        db.flush()
        _link_events(db, alert.id, org_id, act["event_ids"])
        db.commit()
        db.refresh(alert)
        summary = alert_summary(alert)
        metrics.ALERTS_CREATED.labels(sev, act["rule_key"]).inc()
        trig = datetime.fromisoformat(act["trigger_event_time"])
        metrics.ALERT_LATENCY.observe(max(0.0, (datetime.now(timezone.utc) - trig).total_seconds()))
        return summary, True


def alert_summary(a: Alert) -> dict:
    return {"id": str(a.id), "short_id": a.short_id, "title": a.title, "severity": a.severity.value,
            "risk_score": a.risk_score, "status": a.status.value, "category": a.category,
            "entity_type": a.entity_type, "entity_value": a.entity_value, "rule_id": str(a.rule_id),
            "detector_confidence": a.detector_confidence, "occurrence_count": a.occurrence_count,
            "assignee_id": str(a.assignee_id) if a.assignee_id else None,
            "group_id": str(a.group_id) if a.group_id else None,
            "model_version_id": str(a.model_version_id) if a.model_version_id else None,
            "first_seen_at": a.first_seen_at.isoformat(), "last_seen_at": a.last_seen_at.isoformat(),
            "created_at": a.created_at.isoformat(), "updated_at": a.updated_at.isoformat()}


def collapse(activities: list[dict]) -> list[dict]:
    """Merge activities with the same correlation key inside one batch: one DB round trip per
    rule+entity instead of one per event, with the same end state."""
    merged: dict[str, dict] = {}
    for a in activities:
        m = merged.get(a["correlation_key"])
        if m is None:
            merged[a["correlation_key"]] = {**a, "event_ids": list(a["event_ids"])}
            continue
        m["event_ids"] = list(dict.fromkeys(m["event_ids"] + a["event_ids"]))[-200:]
        m["first_seen"], m["last_seen"] = min(m["first_seen"], a["first_seen"]), max(m["last_seen"], a["last_seen"])
        m["factors"] = {**a["factors"], "merged_in_batch": m["factors"].get("merged_in_batch", 1) + 1}
        m["trigger_event_time"] = min(m["trigger_event_time"], a["trigger_event_time"])
    return list(merged.values())


def handle_suspicious(env: dict) -> None:
    org = env["org"]
    out = []
    for act in collapse(env["items"]):
        summary, is_new = upsert_alert(org, act)
        s = summary | {"is_new": is_new}
        out.append(s)
        emit(org, "alert.created" if is_new else "alert.updated", s)
    if out:
        get_bus().publish(T.ALERTS, envelope(T.ALERTS, org, org, out, "alert/v1", env.get("trace_id")))


# ---------------------------------------------------------------- API
class AssignIn(BaseModel):
    user_id: uuid.UUID | None


class StatusIn(BaseModel):
    status: AlertStatus
    comment: str | None = Field(None, max_length=4000)


class ResolveIn(BaseModel):
    outcome: str = Field(pattern="^(true_positive|benign|false_positive)$")
    resolution: str = Field(min_length=3, max_length=4000)


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class EscalateIn(BaseModel):
    comment: str | None = Field(None, max_length=4000)
    create_incident: bool = False


class FeedbackIn(BaseModel):
    verdict: str = Field(pattern="^(true_positive|false_positive)$")
    comment: str | None = Field(None, max_length=2000)


def _get(db: Session, p: Principal, alert_id: uuid.UUID, lock: bool = False) -> Alert:
    q = select(Alert).where(Alert.id == alert_id, Alert.organization_id == p.org_id)
    a = db.scalar(q.with_for_update() if lock else q)
    if not a:
        raise HTTPException(404, "Alert not found")
    return a


def _transition(a: Alert, to: str, p: Principal, comment: str | None = None, **extra) -> None:
    cur = a.status.value
    if to == cur:
        return
    if to not in TRANSITIONS[cur]:
        raise HTTPException(409, f"Cannot move alert from {cur} to {to}")
    a.status = AlertStatus(to)
    now = datetime.now(timezone.utc)
    if to == "acknowledged":
        a.acknowledged_at = now
    if to in ("resolved", "false_positive"):
        a.resolved_at = now
    if to == "investigating" and cur in ("resolved", "false_positive"):
        a.resolved_at = None
    a.history = a.history + [_hist("status", str(p.user_id), **{"from": cur, "to": to}, comment=comment, **extra)]


def _push(db: Session, p: Principal, a: Alert, action: str, details: dict | None = None) -> dict:
    audit(db, p, f"alert.{action}", "alert", a.id, details=details or {})
    db.commit()
    s = alert_summary(a)
    emit(str(p.org_id), "alert.updated", s)
    return s


@router.get("")
def list_alerts(p: Principal = Depends(require("alerts:read")), db: Session = Depends(get_db),
                status: list[str] | None = Query(None), severity: list[str] | None = Query(None),
                assignee: str | None = Query(None, description="'me', 'none' or a user id"),
                q: str | None = Query(None, max_length=200), rule_id: uuid.UUID | None = None,
                category: str | None = None, entity: str | None = Query(None, max_length=255),
                start: datetime | None = None, end: datetime | None = None,
                sort: str = Query("-created_at", pattern="^-?(created_at|risk_score|last_seen_at|severity)$"),
                limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict:
    conds = [Alert.organization_id == p.org_id]
    if status:
        conds.append(Alert.status.in_(status))
    if severity:
        conds.append(Alert.severity.in_(severity))
    if assignee == "me":
        conds.append(Alert.assignee_id == p.user_id)
    elif assignee == "none":
        conds.append(Alert.assignee_id.is_(None))
    elif assignee:
        conds.append(Alert.assignee_id == uuid.UUID(assignee))
    if q:
        conds.append(or_(Alert.title.ilike(f"%{q}%"), Alert.entity_value.ilike(f"%{q}%"),
                         Alert.short_id == (int(q.split("-")[-1]) if q.split("-")[-1].isdigit() else -1)))
    if rule_id:
        conds.append(Alert.rule_id == rule_id)
    if category:
        conds.append(Alert.category == category)
    if entity:
        conds.append(Alert.entity_value == entity)
    if start:
        conds.append(Alert.created_at >= start)
    if end:
        conds.append(Alert.created_at <= end)
    col = sort.lstrip("-")
    order = {"created_at": Alert.created_at, "risk_score": Alert.risk_score, "last_seen_at": Alert.last_seen_at,
             "severity": Alert.risk_score}[col]
    order = order.desc() if sort.startswith("-") else order.asc()
    total = db.scalar(select(func.count()).select_from(Alert).where(and_(*conds)))
    rows = db.scalars(select(Alert).where(and_(*conds)).order_by(order, Alert.id).limit(limit).offset(offset))
    users = {u.id: u.full_name for u in db.scalars(select(User).where(User.organization_id == p.org_id))}
    items = []
    for a in rows:
        s = alert_summary(a)
        s["assignee_name"] = users.get(a.assignee_id)
        items.append(s)
    return {"total": total, "items": items}


@router.get("/{alert_id}")
def get_alert(alert_id: uuid.UUID, p: Principal = Depends(require("alerts:read")), db: Session = Depends(get_db)):
    from app.services.search import event_out
    a = _get(db, p, alert_id)
    rule = db.get(DetectionRule, a.rule_id)
    events = db.scalars(select(SecurityEvent).join(AlertEvent).where(AlertEvent.alert_id == a.id)
                        .order_by(SecurityEvent.event_time).limit(200))
    gid = a.group_id or a.id
    related = db.scalars(select(Alert).where(Alert.organization_id == p.org_id, Alert.id != a.id,
                                             or_(Alert.group_id == gid, Alert.id == gid,
                                                 and_(Alert.entity_value == a.entity_value,
                                                      Alert.entity_value.is_not(None))))
                         .order_by(Alert.created_at.desc()).limit(25))
    mv = db.get(ModelVersion, a.model_version_id) if a.model_version_id else None
    incidents = db.execute(text("SELECT i.id, i.short_id, i.title, i.status FROM incidents i "
                                "JOIN incident_alerts ia ON ia.incident_id = i.id WHERE ia.alert_id = :a"),
                           {"a": a.id}).all()
    assignee = db.get(User, a.assignee_id) if a.assignee_id else None
    return alert_summary(a) | {
        "explanation": a.explanation, "history": a.history, "resolution": a.resolution,
        "assignee_name": assignee.full_name if assignee else None,
        "rule": {"id": str(rule.id), "key": rule.key, "name": rule.name, "type": rule.rule_type.value,
                 "version": a.rule_version, "description": rule.description, "mitre": rule.mitre_techniques},
        "model_version": {"id": str(mv.id), "version": mv.version, "model": mv.model.name,
                          "algorithm": mv.model.algorithm, "metrics": mv.metrics} if mv else None,
        "events": [event_out(e) for e in events], "related_alerts": [alert_summary(x) for x in related],
        "incidents": [{"id": str(i.id), "short_id": i.short_id, "title": i.title, "status": i.status}
                      for i in incidents],
        "confidence_note": CONFIDENCE_NOTE}


@router.post("/{alert_id}/acknowledge")
def acknowledge(alert_id: uuid.UUID, p: Principal = Depends(require("alerts:write")), db: Session = Depends(get_db)):
    a = _get(db, p, alert_id, lock=True)
    _transition(a, "acknowledged", p)
    if a.assignee_id is None:
        a.assignee_id = p.user_id
    return _push(db, p, a, "acknowledge")


@router.post("/{alert_id}/assign")
def assign(alert_id: uuid.UUID, body: AssignIn, p: Principal = Depends(require("alerts:write")),
           db: Session = Depends(get_db)):
    a = _get(db, p, alert_id, lock=True)
    if body.user_id:
        u = db.get(User, body.user_id)
        if not u or u.organization_id != p.org_id or not u.is_active:
            raise HTTPException(400, "Assignee must be an active user in your organization")
        if "alerts:write" not in {x.code for x in u.role.permissions}:
            raise HTTPException(400, "Assignee's role cannot work alerts")
    a.assignee_id = body.user_id
    a.history = a.history + [_hist("assigned", str(p.user_id), to=str(body.user_id) if body.user_id else None)]
    if body.user_id and body.user_id != p.user_id:
        from app.services.notifications import notify_users
        notify_users(db, p.org_id, [body.user_id], "alert.assigned", a.severity.value,
                     f"ALR-{a.short_id} assigned to you", a.title, f"/alerts/{a.id}", f"alert-assign:{a.id}:{body.user_id}")
    return _push(db, p, a, "assign", {"to": str(body.user_id) if body.user_id else None})


@router.post("/{alert_id}/status")
def set_status(alert_id: uuid.UUID, body: StatusIn, p: Principal = Depends(require("alerts:write")),
               db: Session = Depends(get_db)):
    if body.status.value in ("resolved", "false_positive"):
        raise HTTPException(400, "Use /resolve so the outcome and resolution are recorded")
    a = _get(db, p, alert_id, lock=True)
    _transition(a, body.status.value, p, body.comment)
    return _push(db, p, a, "status", {"to": body.status.value})


@router.post("/{alert_id}/escalate")
def escalate(alert_id: uuid.UUID, body: EscalateIn, p: Principal = Depends(require("alerts:write")),
             db: Session = Depends(get_db)):
    a = _get(db, p, alert_id, lock=True)
    _transition(a, "escalated", p, body.comment)
    up = SEV_ORDER[min(len(SEV_ORDER) - 1, SEV_ORDER.index(a.severity.value) + 1)]
    a.severity = Severity(up)
    incident = None
    if body.create_incident:
        if not p.can("incidents:write"):
            raise HTTPException(403, "Missing permission: incidents:write")
        from app.services.incidents import create_incident_from_alerts
        incident = create_incident_from_alerts(db, p, [a], a.title, up, body.comment or "")
    from app.services.notifications import notify_policy
    notify_policy(db, p.org_id, "alert.escalated", up, f"ALR-{a.short_id} escalated", a.title, f"/alerts/{a.id}",
                  f"alert-escalated:{a.id}")
    res = _push(db, p, a, "escalate", {"incident": str(incident.id) if incident else None})
    return res | {"incident_id": str(incident.id) if incident else None}


@router.post("/{alert_id}/resolve")
def resolve(alert_id: uuid.UUID, body: ResolveIn, p: Principal = Depends(require("alerts:write")),
            db: Session = Depends(get_db)):
    a = _get(db, p, alert_id, lock=True)
    to = "false_positive" if body.outcome == "false_positive" else "resolved"
    _transition(a, to, p, body.resolution, outcome=body.outcome)
    a.resolution = f"[{body.outcome}] {body.resolution}"
    if body.outcome in ("false_positive", "true_positive"):
        record_feedback(db, a, body.outcome)
    return _push(db, p, a, "resolve", {"outcome": body.outcome})


@router.post("/{alert_id}/comments")
def comment(alert_id: uuid.UUID, body: CommentIn, p: Principal = Depends(require("alerts:write")),
            db: Session = Depends(get_db)):
    a = _get(db, p, alert_id, lock=True)
    a.history = a.history + [_hist("comment", str(p.user_id), body=body.body, author=p.email)]
    return _push(db, p, a, "comment")


@router.post("/{alert_id}/feedback")
def feedback(alert_id: uuid.UUID, body: FeedbackIn, p: Principal = Depends(require("alerts:write")),
             db: Session = Depends(get_db)):
    a = _get(db, p, alert_id, lock=True)
    record_feedback(db, a, body.verdict)
    a.history = a.history + [_hist("feedback", str(p.user_id), verdict=body.verdict, comment=body.comment)]
    return _push(db, p, a, "feedback", {"verdict": body.verdict})


def record_feedback(db: Session, a: Alert, verdict: str) -> None:
    """Analyst feedback -> rule tuning statistics + threshold suggestion; UEBA learns benign patterns.
    Nothing is auto-applied to threshold rules: an admin reviews the suggestion (Phase 8/14)."""
    rule = db.scalar(select(DetectionRule).where(DetectionRule.id == a.rule_id).with_for_update())
    t = dict(rule.tuning or {})
    key = "fp" if verdict == "false_positive" else "tp"
    t[key] = int(t.get(key, 0)) + 1
    t["last_feedback_at"] = datetime.now(timezone.utc).isoformat()
    if key == "fp":
        obs = (a.explanation.get("latest_factors") or a.explanation.get("factors") or {}).get("observed")
        if obs:
            t["fp_observed"] = (t.get("fp_observed", []) + [obs])[-20:]
    total = t.get("tp", 0) + t.get("fp", 0)
    t["fp_rate"] = round(t.get("fp", 0) / total, 3) if total else None
    thr = (rule.definition or {}).get("threshold")
    if rule.rule_type.value == "threshold" and thr and t.get("fp", 0) >= 5 and t["fp_rate"] >= 0.5 \
            and t.get("fp_observed"):
        t["suggestion"] = {"threshold": max(thr + 1, max(t["fp_observed"]) + 1), "current_threshold": thr,
                           "reason": f"{t['fp']} of {total} reviewed alerts were false positives; "
                                     f"FP alerts peaked at {max(t['fp_observed'])}",
                           "created_at": t["last_feedback_at"]}
    rule.tuning = t
    if rule.rule_type.value == "behavioral" and verdict == "false_positive":
        from app.services.ueba import learn_from_false_positive
        learn_from_false_positive(db, a)
