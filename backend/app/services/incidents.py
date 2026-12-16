"""Incident Response Service (Phase 11).

Lifecycle NEW -> TRIAGED -> INVESTIGATING -> CONTAINMENT -> RESOLUTION -> CLOSED, enforced here
and (for CLOSED) by a DB constraint. Response actions are *requests* recorded on the incident,
sent to admins and (optionally) to the organization's own automation webhook. They need the
playbooks:execute permission, an explicit confirm flag, and a target the organization owns.
"""
import hashlib
import json
import uuid
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.bus import T, envelope, get_bus
from app.core.audit import audit
from app.core.db import get_db
from app.core.deps import Principal, require
from app.models import (Alert, AlertEvent, Incident, IncidentAssignment, IncidentNote, Organization,
                        SecurityEvent, SecuritySource, User)
from app.models.base import IncidentStatus, Severity
from app.services.alerts import alert_summary, next_counter
from app.services.realtime import emit

router = APIRouter(prefix="/api/v1/incidents", tags=["incidents"])

FLOW = {
    "new": {"triaged"},
    "triaged": {"investigating"},
    "investigating": {"containment", "resolution"},
    "containment": {"resolution", "investigating"},
    "resolution": {"closed", "investigating"},
    "closed": {"investigating"},
}

PLAYBOOKS: dict[str, dict] = {
    "suspicious_authentication": {
        "name": "Suspicious authentication activity",
        "steps": ["Review suspicious authentication activity (source IPs, times, targeted accounts)",
                  "Check for any successful login from the same source",
                  "Verify affected account ownership with the user or their manager",
                  "Review MFA status of the affected accounts",
                  "Request credential rotation if ownership cannot be confirmed",
                  "Preserve investigation evidence"]},
    "suspected_compromise": {
        "name": "Suspected account or host compromise",
        "steps": ["Escalate suspected compromise to the Security Administrator",
                  "Identify affected accounts and hosts",
                  "Review relevant endpoint logs on affected hosts",
                  "Preserve investigation evidence before any change",
                  "Request credential rotation for affected accounts",
                  "Request host isolation from IT operations (manual, owner-approved)",
                  "Document root cause and lessons learned"]},
    "network_scanning": {
        "name": "Port-scan-like or unusual network activity",
        "steps": ["Identify the source host and its owner",
                  "Confirm whether the activity was an authorized scan or test",
                  "Review targeted hosts and ports",
                  "Check for follow-on successful connections to targeted services",
                  "Request firewall rule review if exposure is confirmed",
                  "Preserve investigation evidence"]},
    "denial_of_service": {
        "name": "Denial-of-service-like traffic",
        "steps": ["Confirm service impact with the service owner",
                  "Identify top sources and destination services",
                  "Coordinate rate limiting / upstream filtering with network team",
                  "Monitor until traffic returns to baseline",
                  "Preserve investigation evidence"]},
    "ids_or_intel_match": {
        "name": "IDS alert or threat-intel match",
        "steps": ["Review the signature / indicator and its source documentation",
                  "Determine whether the internal host initiated or received the traffic",
                  "Review endpoint logs on the internal host",
                  "Escalate suspected compromise if malicious behavior is confirmed",
                  "Preserve investigation evidence"]},
}
CATEGORY_PLAYBOOK = {"brute_force": "suspicious_authentication", "password_spray": "suspicious_authentication",
                     "behavior_anomaly": "suspicious_authentication", "account_lockout": "suspicious_authentication",
                     "credential_compromise": "suspected_compromise", "privilege_change": "suspected_compromise",
                     "defense_evasion": "suspected_compromise", "port_scan": "network_scanning",
                     "network_anomaly": "network_scanning", "ml_anomaly": "network_scanning",
                     "denial_of_service": "denial_of_service", "ids_alert": "ids_or_intel_match",
                     "threat_intel": "ids_or_intel_match", "web_attack": "ids_or_intel_match"}
ACTIONS = {
    "request_credential_rotation": "username",
    "request_host_isolation": "hostname",
    "notify_account_owner": "username",
    "preserve_evidence": None,
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _checklist(key: str) -> list[dict]:
    return [{"step": s, "done": False, "done_by": None, "done_at": None} for s in PLAYBOOKS[key]["steps"]]


def _note(db: Session, inc: Incident, p: Principal | None, kind: str, body: str, data: dict | None = None):
    db.add(IncidentNote(incident_id=inc.id, author_id=p.user_id if p else None, kind=kind, body=body[:8000],
                        data=data or {}))


def _publish(inc: Incident, action: str, p: Principal | None) -> None:
    payload = {"id": str(inc.id), "short_id": inc.short_id, "title": inc.title, "status": inc.status.value,
               "severity": inc.severity.value, "action": action, "by": str(p.user_id) if p else None}
    emit(str(inc.organization_id), "incident.updated", payload)
    get_bus().publish(T.INCIDENTS, envelope(T.INCIDENTS, str(inc.organization_id), str(inc.id), [payload],
                                            "incident/v1"))


def create_incident_from_alerts(db: Session, p: Principal, alerts: list[Alert], title: str, severity: str,
                                summary: str = "", playbook_key: str | None = None) -> Incident:
    if playbook_key is None and alerts:
        playbook_key = CATEGORY_PLAYBOOK.get(alerts[0].category or "", "suspected_compromise")
    if playbook_key and playbook_key not in PLAYBOOKS:
        raise HTTPException(400, "Unknown playbook")
    inc = Incident(organization_id=p.org_id, short_id=next_counter(db, p.org_id, "incident"), title=title[:255],
                   summary=summary, severity=Severity(severity), created_by_id=p.user_id, playbook_key=playbook_key,
                   checklist=_checklist(playbook_key) if playbook_key else [])
    inc.alerts = list(alerts)
    db.add(inc)
    db.flush()
    db.add(IncidentAssignment(incident_id=inc.id, user_id=p.user_id, assigned_by_id=p.user_id))
    _note(db, inc, p, "system", f"Incident created from {len(alerts)} alert(s)",
          {"alerts": [f"ALR-{a.short_id}" for a in alerts], "playbook": playbook_key})
    audit(db, p, "incident.create", "incident", inc.id, details={"alerts": [str(a.id) for a in alerts]})
    db.flush()
    _publish(inc, "created", p)
    return inc


# ---------------------------------------------------------------- schemas
class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    summary: str = Field("", max_length=8000)
    severity: Severity
    alert_ids: list[uuid.UUID] = Field(default_factory=list, max_length=200)
    playbook_key: str | None = None


class IncidentPatch(BaseModel):
    title: str | None = Field(None, min_length=3, max_length=255)
    summary: str | None = Field(None, max_length=8000)
    severity: Severity | None = None


class TransitionIn(BaseModel):
    to: IncidentStatus
    comment: str | None = Field(None, max_length=4000)
    resolution_notes: str | None = Field(None, max_length=8000)
    force: bool = False


class AssignIn(BaseModel):
    user_id: uuid.UUID
    role: str = Field("lead", pattern="^(lead|support)$")


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=8000)


class AlertsIn(BaseModel):
    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=200)


class EvidenceIn(BaseModel):
    kind: str = Field(pattern="^(event|alert|file|url|note)$")
    ref: str = Field(min_length=1, max_length=1000)
    description: str = Field("", max_length=2000)


class ChecklistIn(BaseModel):
    done: bool


class PlaybookIn(BaseModel):
    key: str


class ActionIn(BaseModel):
    action: str
    target: str | None = Field(None, max_length=255)
    reason: str = Field(min_length=5, max_length=2000)
    confirm: bool = False


# ---------------------------------------------------------------- helpers
def _get(db: Session, p: Principal, incident_id: uuid.UUID) -> Incident:
    inc = db.scalar(select(Incident).where(Incident.id == incident_id, Incident.organization_id == p.org_id)
                    .with_for_update())
    if not inc:
        raise HTTPException(404, "Incident not found")
    return inc


def _alerts(db: Session, p: Principal, ids: list[uuid.UUID]) -> list[Alert]:
    rows = list(db.scalars(select(Alert).where(Alert.id.in_(ids), Alert.organization_id == p.org_id)))
    if len(rows) != len(set(ids)):
        raise HTTPException(400, "One or more alerts not found in your organization")
    return rows


def lead_of(inc: Incident) -> uuid.UUID | None:
    for a in inc.assignments:
        if a.unassigned_at is None and a.role == "lead":
            return a.user_id
    return None


def incident_summary(inc: Incident, users: dict | None = None) -> dict:
    lead = lead_of(inc)
    done = sum(1 for c in inc.checklist if c.get("done"))
    return {"id": str(inc.id), "short_id": inc.short_id, "title": inc.title, "severity": inc.severity.value,
            "status": inc.status.value, "playbook_key": inc.playbook_key, "lead_id": str(lead) if lead else None,
            "lead_name": (users or {}).get(lead), "alert_count": len(inc.alerts),
            "checklist_progress": [done, len(inc.checklist)], "created_at": inc.created_at.isoformat(),
            "updated_at": inc.updated_at.isoformat(), "closed_at": inc.closed_at.isoformat() if inc.closed_at else None}


def _users(db: Session, org_id) -> dict:
    return {u.id: u.full_name for u in db.scalars(select(User).where(User.organization_id == org_id))}


# ---------------------------------------------------------------- routes
@router.get("/playbooks")
def playbooks(p: Principal = Depends(require("incidents:read"))) -> dict:
    return {"playbooks": {k: v for k, v in PLAYBOOKS.items()},
            "actions": {k: {"target": v} for k, v in ACTIONS.items()}}


@router.get("")
def list_incidents(p: Principal = Depends(require("incidents:read")), db: Session = Depends(get_db),
                   status: list[str] | None = Query(None), severity: list[str] | None = Query(None),
                   q: str | None = Query(None, max_length=200), mine: bool = False,
                   limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)) -> dict:
    conds = [Incident.organization_id == p.org_id]
    if status:
        conds.append(Incident.status.in_(status))
    if severity:
        conds.append(Incident.severity.in_(severity))
    if q:
        tail = q.split("-")[-1]
        conds.append(or_(Incident.title.ilike(f"%{q}%"),
                         Incident.short_id == (int(tail) if tail.isdigit() else -1)))
    if mine:
        conds.append(Incident.id.in_(select(IncidentAssignment.incident_id).where(
            IncidentAssignment.user_id == p.user_id, IncidentAssignment.unassigned_at.is_(None))))
    total = db.scalar(select(func.count()).select_from(Incident).where(and_(*conds)))
    users = _users(db, p.org_id)
    rows = db.scalars(select(Incident).where(and_(*conds)).order_by(Incident.created_at.desc()).limit(limit)
                      .offset(offset))
    return {"total": total, "items": [incident_summary(i, users) for i in rows]}


@router.post("", status_code=201)
def create(body: IncidentIn, p: Principal = Depends(require("incidents:write")), db: Session = Depends(get_db)):
    alerts = _alerts(db, p, body.alert_ids) if body.alert_ids else []
    inc = create_incident_from_alerts(db, p, alerts, body.title, body.severity.value, body.summary,
                                      body.playbook_key)
    db.commit()
    return incident_summary(inc)


@router.get("/{incident_id}")
def detail(incident_id: uuid.UUID, p: Principal = Depends(require("incidents:read")), db: Session = Depends(get_db)):
    inc = db.scalar(select(Incident).where(Incident.id == incident_id, Incident.organization_id == p.org_id))
    if not inc:
        raise HTTPException(404, "Incident not found")
    users = _users(db, p.org_id)
    return incident_summary(inc, users) | {
        "summary": inc.summary, "checklist": inc.checklist, "evidence_refs": inc.evidence_refs,
        "resolution_notes": inc.resolution_notes,
        "playbook": PLAYBOOKS.get(inc.playbook_key or "", {}).get("name"),
        "alerts": [alert_summary(a) for a in sorted(inc.alerts, key=lambda a: a.created_at)],
        "assignments": [{"user_id": str(a.user_id), "user_name": users.get(a.user_id), "role": a.role,
                         "assigned_at": a.assigned_at.isoformat(),
                         "unassigned_at": a.unassigned_at.isoformat() if a.unassigned_at else None}
                        for a in inc.assignments],
        "timeline": [{"id": str(n.id), "kind": n.kind, "body": n.body, "data": n.data,
                      "author": users.get(n.author_id), "created_at": n.created_at.isoformat()} for n in inc.notes]}


@router.patch("/{incident_id}")
def patch(incident_id: uuid.UUID, body: IncidentPatch, p: Principal = Depends(require("incidents:write")),
          db: Session = Depends(get_db)):
    inc = _get(db, p, incident_id)
    changes = body.model_dump(exclude_none=True)
    for k, v in changes.items():
        setattr(inc, k, v)
    _note(db, inc, p, "system", "Incident updated", {k: str(v) for k, v in changes.items()})
    audit(db, p, "incident.update", "incident", inc.id, details={k: str(v) for k, v in changes.items()})
    db.commit()
    _publish(inc, "updated", p)
    return incident_summary(inc)


@router.post("/{incident_id}/transition")
def transition(incident_id: uuid.UUID, body: TransitionIn, p: Principal = Depends(require("incidents:write")),
               db: Session = Depends(get_db)):
    inc = _get(db, p, incident_id)
    cur, to = inc.status.value, body.to.value
    if to not in FLOW[cur]:
        raise HTTPException(409, f"Cannot move incident from {cur.upper()} to {to.upper()}. "
                                 f"Allowed: {', '.join(s.upper() for s in sorted(FLOW[cur]))}")
    if (to == "closed" or cur == "closed") and not p.can("incidents:close"):
        raise HTTPException(403, "Missing permission: incidents:close")
    if to == "closed":
        notes = body.resolution_notes or inc.resolution_notes
        if not notes or len(notes.strip()) < 10:
            raise HTTPException(400, "Closing requires resolution notes (at least 10 characters)")
        open_steps = [c["step"] for c in inc.checklist if not c.get("done")]
        if open_steps and not body.force:
            raise HTTPException(409, f"{len(open_steps)} checklist step(s) still open; complete them or pass force=true")
        inc.resolution_notes = notes
        inc.closed_at = datetime.now(timezone.utc)
    if cur == "closed":
        inc.closed_at = None
    if body.resolution_notes and to != "closed":
        inc.resolution_notes = body.resolution_notes
    inc.status = IncidentStatus(to)
    _note(db, inc, p, "status_change", body.comment or f"{cur.upper()} → {to.upper()}", {"from": cur, "to": to})
    audit(db, p, "incident.transition", "incident", inc.id, details={"from": cur, "to": to})
    db.commit()
    _publish(inc, f"status:{to}", p)
    return incident_summary(inc)


@router.post("/{incident_id}/assign")
def assign(incident_id: uuid.UUID, body: AssignIn, p: Principal = Depends(require("incidents:write")),
           db: Session = Depends(get_db)):
    inc = _get(db, p, incident_id)
    u = db.get(User, body.user_id)
    if not u or u.organization_id != p.org_id or not u.is_active:
        raise HTTPException(400, "Assignee must be an active user in your organization")
    now = datetime.now(timezone.utc)
    for a in inc.assignments:
        if a.unassigned_at is None and (a.user_id == u.id or (body.role == "lead" and a.role == "lead")):
            a.unassigned_at = now
    db.flush()
    db.add(IncidentAssignment(incident_id=inc.id, user_id=u.id, assigned_by_id=p.user_id, role=body.role))
    _note(db, inc, p, "system", f"{u.full_name} assigned as {body.role}", {"user_id": str(u.id)})
    from app.services.notifications import notify_users
    notify_users(db, p.org_id, [u.id], "incident.assigned", inc.severity.value,
                 f"INC-{inc.short_id} assigned to you ({body.role})", inc.title, f"/incidents/{inc.id}",
                 f"incident-assign:{inc.id}:{u.id}:{now.timestamp():.0f}")
    audit(db, p, "incident.assign", "incident", inc.id, details={"user": str(u.id), "role": body.role})
    db.commit()
    _publish(inc, "assigned", p)
    return {"assigned": True}


@router.post("/{incident_id}/notes", status_code=201)
def add_note(incident_id: uuid.UUID, body: NoteIn, p: Principal = Depends(require("incidents:write")),
             db: Session = Depends(get_db)):
    inc = _get(db, p, incident_id)
    _note(db, inc, p, "note", body.body)
    audit(db, p, "incident.note", "incident", inc.id)
    db.commit()
    _publish(inc, "note", p)
    return {"added": True}


@router.post("/{incident_id}/alerts")
def link_alerts(incident_id: uuid.UUID, body: AlertsIn, p: Principal = Depends(require("incidents:write")),
                db: Session = Depends(get_db)):
    inc = _get(db, p, incident_id)
    new = [a for a in _alerts(db, p, body.alert_ids) if a not in inc.alerts]
    inc.alerts = inc.alerts + new
    _note(db, inc, p, "evidence", f"Linked {len(new)} alert(s)", {"alerts": [f"ALR-{a.short_id}" for a in new]})
    audit(db, p, "incident.link_alerts", "incident", inc.id, details={"alerts": [str(a.id) for a in new]})
    db.commit()
    return {"linked": len(new)}


@router.post("/{incident_id}/evidence", status_code=201)
def add_evidence(incident_id: uuid.UUID, body: EvidenceIn, p: Principal = Depends(require("incidents:write")),
                 db: Session = Depends(get_db)):
    inc = _get(db, p, incident_id)
    item = body.model_dump() | {"added_by": p.email, "added_at": _now()}
    if body.kind == "event":
        try:
            ev = db.get(SecurityEvent, uuid.UUID(body.ref))
        except ValueError:
            ev = None
        if not ev or ev.organization_id != p.org_id:
            raise HTTPException(400, "Event not found")
        item["sha256"] = hashlib.sha256(json.dumps(ev.normalized, sort_keys=True, default=str).encode()).hexdigest()
    inc.evidence_refs = inc.evidence_refs + [item]
    _note(db, inc, p, "evidence", f"Evidence added: {body.kind} {body.ref[:80]}", item)
    audit(db, p, "incident.evidence", "incident", inc.id, details={"kind": body.kind, "ref": body.ref[:200]})
    db.commit()
    return item


@router.post("/{incident_id}/checklist/{index}")
def checklist(incident_id: uuid.UUID, index: int, body: ChecklistIn,
              p: Principal = Depends(require("incidents:write")), db: Session = Depends(get_db)):
    inc = _get(db, p, incident_id)
    if not 0 <= index < len(inc.checklist):
        raise HTTPException(404, "Checklist step not found")
    items = [dict(c) for c in inc.checklist]
    items[index].update(done=body.done, done_by=p.email if body.done else None, done_at=_now() if body.done else None)
    inc.checklist = items
    _note(db, inc, p, "system", f"Checklist: {'✓' if body.done else '↺'} {items[index]['step']}")
    db.commit()
    return {"checklist": inc.checklist}


@router.post("/{incident_id}/playbook")
def apply_playbook(incident_id: uuid.UUID, body: PlaybookIn, p: Principal = Depends(require("incidents:write")),
                   db: Session = Depends(get_db)):
    if body.key not in PLAYBOOKS:
        raise HTTPException(400, "Unknown playbook")
    inc = _get(db, p, incident_id)
    existing = {c["step"] for c in inc.checklist}
    inc.checklist = inc.checklist + [c for c in _checklist(body.key) if c["step"] not in existing]
    inc.playbook_key = inc.playbook_key or body.key
    _note(db, inc, p, "system", f"Playbook applied: {PLAYBOOKS[body.key]['name']}")
    db.commit()
    return {"checklist": inc.checklist}


def _target_is_owned(db: Session, org_id, kind: str, target: str) -> bool:
    if kind == "username":
        return bool(db.scalar(select(SecurityEvent.id).where(SecurityEvent.organization_id == org_id,
                                                             SecurityEvent.username == target).limit(1))) or \
            bool(db.scalar(select(User.id).where(User.organization_id == org_id, User.email == target)))
    if kind == "hostname":
        return bool(db.scalar(select(SecurityEvent.id).where(SecurityEvent.organization_id == org_id,
                                                             SecurityEvent.hostname == target).limit(1))) or \
            bool(db.scalar(select(SecuritySource.id).where(SecuritySource.organization_id == org_id,
                                                           SecuritySource.config["hostname"].astext == target)))
    return False


@router.post("/{incident_id}/actions")
def response_action(incident_id: uuid.UUID, body: ActionIn, p: Principal = Depends(require("playbooks:execute")),
                    db: Session = Depends(get_db)):
    if body.action not in ACTIONS:
        raise HTTPException(400, f"Unknown action. Allowed: {', '.join(ACTIONS)}")
    if not body.confirm:
        raise HTTPException(400, "Response actions require explicit confirmation (confirm=true)")
    inc = _get(db, p, incident_id)
    kind = ACTIONS[body.action]
    if kind:
        if not body.target or not _target_is_owned(db, p.org_id, kind, body.target):
            audit(db, p, "incident.action", "incident", inc.id, outcome="denied",
                  details={"action": body.action, "target": body.target, "reason": "target_not_owned"})
            db.commit()
            raise HTTPException(400, f"Target must be a {kind} observed in your organization's monitored systems")
    result: dict = {"action": body.action, "target": body.target, "requested_by": p.email, "requested_at": _now(),
                    "reason": body.reason}
    if body.action == "preserve_evidence":
        ids = [r[0] for r in db.execute(select(AlertEvent.event_id).where(
            AlertEvent.alert_id.in_([a.id for a in inc.alerts])))]
        events = db.scalars(select(SecurityEvent).where(SecurityEvent.id.in_(ids)).order_by(SecurityEvent.event_time))
        manifest = [{"event_id": str(e.id), "event_time": e.event_time.isoformat(), "sha256": hashlib.sha256(
            json.dumps(e.normalized, sort_keys=True, default=str).encode()).hexdigest()} for e in events]
        inc.evidence_refs = inc.evidence_refs + [{"kind": "manifest", "ref": f"evidence-manifest-{_now()}",
                                                  "description": f"{len(manifest)} events hashed",
                                                  "items": manifest, "added_by": p.email, "added_at": _now()}]
        result["preserved_events"] = len(manifest)
    else:
        org = db.get(Organization, p.org_id)
        hook = (org.settings or {}).get("response_webhook_url")
        result["delivery"] = "recorded"
        if hook:
            try:
                httpx.post(hook, json={"incident": f"INC-{inc.short_id}", **result}, timeout=5).raise_for_status()
                result["delivery"] = "webhook_sent"
            except Exception as e:
                result["delivery"] = f"webhook_failed: {type(e).__name__}"
        from app.services.notifications import notify_policy
        notify_policy(db, p.org_id, "incident.action_requested", inc.severity.value,
                      f"INC-{inc.short_id}: {body.action.replace('_', ' ')} requested",
                      f"Target {body.target}. Reason: {body.reason}", f"/incidents/{inc.id}",
                      f"action:{inc.id}:{body.action}:{body.target}:{_now()}")
    _note(db, inc, p, "action", f"Response action: {body.action.replace('_', ' ')}"
          + (f" → {body.target}" if body.target else ""), result)
    audit(db, p, "incident.action", "incident", inc.id, details=result | {"items": None})
    db.commit()
    _publish(inc, f"action:{body.action}", p)
    return result


@router.get("/{incident_id}/report")
def report(incident_id: uuid.UUID, fmt: str = Query("md", pattern="^(md|json)$"),
           p: Principal = Depends(require("incidents:read", "events:export")), db: Session = Depends(get_db)):
    d = detail(incident_id, p, db)
    audit(db, p, "incident.report", "incident", incident_id, details={"format": fmt})
    db.commit()
    if fmt == "json":
        return d
    lines = [f"# INC-{d['short_id']}: {d['title']}", "",
             f"**Severity:** {d['severity']} · **Status:** {d['status'].upper()} · "
             f"**Lead:** {d['lead_name'] or 'unassigned'} · **Playbook:** {d['playbook'] or '—'}",
             f"**Opened:** {d['created_at']} · **Closed:** {d['closed_at'] or '—'}", "",
             "## Summary", d["summary"] or "_No summary._", "",
             "## Related alerts", "| Alert | Severity | Risk | Title | Status |", "|---|---|---|---|---|"]
    lines += [f"| ALR-{a['short_id']} | {a['severity']} | {a['risk_score']} | {a['title']} | {a['status']} |"
              for a in d["alerts"]] or ["| — | | | | |"]
    lines += ["", "## Investigation checklist"]
    lines += [f"- [{'x' if c['done'] else ' '}] {c['step']}" + (f" _(by {c['done_by']})_" if c.get("done_by") else "")
              for c in d["checklist"]] or ["_None._"]
    lines += ["", "## Evidence"]
    lines += [f"- **{e['kind']}** `{e['ref'][:80]}` {e.get('description', '')}" + (
        f" (sha256 {e['sha256'][:16]}…)" if e.get("sha256") else "") for e in d["evidence_refs"]] or ["_None._"]
    lines += ["", "## Timeline"]
    lines += [f"- `{n['created_at'][:19]}Z` **{n['kind']}** {n['author'] or 'system'}: {n['body']}"
              for n in d["timeline"]]
    lines += ["", "## Resolution", d["resolution_notes"] or "_Not resolved._", "",
              f"_Generated by SENTINELX on {_now()[:19]}Z by {p.email}. Detector confidence values describe "
              f"detector signal strength, not the probability that an attack occurred._"]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")
