"""Event search & investigation (Phase 13).

Postgres serves search by default (indexed filters + ILIKE text match). When
SENTINELX_OPENSEARCH_ENABLED=true every stored event is also mirrored into daily
`sentinelx-events-YYYY.MM.DD` indices and /events/search queries OpenSearch instead.
"""
import csv
import io
import ipaddress
import logging
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, require
from app.models import Alert, AlertEvent, Incident, NetworkEvent, SecurityEvent

log = logging.getLogger("sentinelx.search")
router = APIRouter(prefix="/api/v1/events", tags=["events"])

INDEX_TEMPLATE = {
    "index_patterns": ["sentinelx-events-*"],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0, "refresh_interval": "5s"},
        "mappings": {"dynamic": False, "properties": {
            "organization_id": {"type": "keyword"}, "source_id": {"type": "keyword"},
            "event_time": {"type": "date"}, "category": {"type": "keyword"}, "action": {"type": "keyword"},
            "severity": {"type": "keyword"}, "description": {"type": "text"},
            "src_ip": {"type": "ip"}, "dst_ip": {"type": "ip"}, "protocol": {"type": "keyword"},
            "username": {"type": "keyword"}, "hostname": {"type": "keyword"}, "origin": {"type": "keyword"},
            "network": {"properties": {"dst_port": {"type": "integer"}, "bytes_out": {"type": "long"},
                                       "bytes_in": {"type": "long"}, "conn_state": {"type": "keyword"}}}}}},
}


@lru_cache
def os_client():
    from opensearchpy import OpenSearch
    c = OpenSearch(get_settings().opensearch_url, timeout=10)
    try:
        c.indices.put_index_template(name="sentinelx-events", body=INDEX_TEMPLATE)
    except Exception:
        log.exception("could not install index template")
    return c


def mirror_events(events: list[dict]) -> None:
    if not get_settings().opensearch_enabled or not events:
        return
    from opensearchpy import helpers
    actions = [{"_op_type": "index", "_index": f"sentinelx-events-{e['event_time'][:10].replace('-', '.')}",
                "_id": e["dedup_hash"],  # idempotent re-index
                "_source": {k: e.get(k) for k in ("organization_id", "source_id", "event_time", "category", "action",
                                                  "severity", "description", "src_ip", "dst_ip", "protocol",
                                                  "username", "hostname", "origin", "network")} | {"event_id": e["id"]}}
               for e in events]
    helpers.bulk(os_client(), actions, raise_on_error=True)


def event_out(e: SecurityEvent, net: NetworkEvent | None = None) -> dict:
    n = net or e.network
    return {"id": str(e.id), "event_time": e.event_time.isoformat(), "ingested_at": e.ingested_at.isoformat(),
            "source_id": str(e.source_id), "category": e.category.value, "action": e.action,
            "severity": e.severity.value, "description": e.description,
            "src_ip": str(e.src_ip) if e.src_ip else None, "dst_ip": str(e.dst_ip) if e.dst_ip else None,
            "protocol": e.protocol, "username": e.username, "hostname": e.hostname, "origin": e.origin.value,
            "raw_ref": e.raw_ref, "normalized": e.normalized,
            "network": {c: getattr(n, c) for c in ("src_port", "dst_port", "transport", "app_protocol",
                                                   "duration_seconds", "bytes_out", "bytes_in", "conn_state")}
            if n else None}


def _filters(org_id, start, end, q, ip, username, category, severity, action, source_id, origin, hostname):
    conds = [SecurityEvent.organization_id == org_id]
    if start:
        conds.append(SecurityEvent.event_time >= start)
    if end:
        conds.append(SecurityEvent.event_time <= end)
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise HTTPException(400, "ip must be a valid IP address")
        conds.append(or_(SecurityEvent.src_ip == ip, SecurityEvent.dst_ip == ip))
    if username:
        conds.append(SecurityEvent.username == username)
    if category:
        conds.append(SecurityEvent.category.in_(category))
    if severity:
        conds.append(SecurityEvent.severity.in_(severity))
    if action:
        conds.append(SecurityEvent.action == action)
    if source_id:
        conds.append(SecurityEvent.source_id == source_id)
    if origin:
        conds.append(SecurityEvent.origin == origin)
    if hostname:
        conds.append(SecurityEvent.hostname == hostname)
    if q:
        like = f"%{q.replace('%', '').replace('_', '')}%"
        conds.append(or_(SecurityEvent.description.ilike(like), SecurityEvent.username.ilike(like),
                         SecurityEvent.hostname.ilike(like), SecurityEvent.action.ilike(like)))
    return and_(*conds)


def _search_opensearch(org_id, start, end, q, ip, username, category, severity, limit, offset) -> dict:
    must = [{"term": {"organization_id": str(org_id)}}]
    rng = {}
    if start:
        rng["gte"] = start.isoformat()
    if end:
        rng["lte"] = end.isoformat()
    if rng:
        must.append({"range": {"event_time": rng}})
    if ip:
        must.append({"bool": {"should": [{"term": {"src_ip": ip}}, {"term": {"dst_ip": ip}}]}})
    if username:
        must.append({"term": {"username": username}})
    if category:
        must.append({"terms": {"category": category}})
    if severity:
        must.append({"terms": {"severity": severity}})
    if q:
        must.append({"simple_query_string": {"query": q, "fields": ["description", "username", "hostname", "action"]}})
    res = os_client().search(index="sentinelx-events-*", body={
        "query": {"bool": {"filter": must}}, "sort": [{"event_time": "desc"}], "from": offset, "size": limit,
        "track_total_hits": 100000})
    return {"total": res["hits"]["total"]["value"], "backend": "opensearch",
            "items": [h["_source"] | {"id": h["_source"].get("event_id")} for h in res["hits"]["hits"]]}


@router.get("/search")
def search(p: Principal = Depends(require("events:read")), db: Session = Depends(get_db),
           q: str | None = Query(None, max_length=200), start: datetime | None = None, end: datetime | None = None,
           ip: str | None = None, username: str | None = Query(None, max_length=255),
           category: list[str] | None = Query(None), severity: list[str] | None = Query(None),
           action: str | None = None, source_id: uuid.UUID | None = None, hostname: str | None = None,
           origin: str | None = Query(None, pattern="^(ingested|synthetic|dataset)$"),
           limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0, le=100_000)) -> dict:
    if get_settings().opensearch_enabled and not (action or source_id or origin or hostname):
        try:
            return _search_opensearch(p.org_id, start, end, q, ip, username, category, severity, limit, offset)
        except Exception:
            log.exception("OpenSearch query failed, falling back to Postgres")
    cond = _filters(p.org_id, start, end, q, ip, username, category, severity, action, source_id, origin, hostname)
    total = db.scalar(select(func.count()).select_from(SecurityEvent).where(cond))
    rows = db.execute(select(SecurityEvent, NetworkEvent).outerjoin(NetworkEvent).where(cond)
                      .order_by(SecurityEvent.event_time.desc()).limit(limit).offset(offset)).all()
    return {"total": total, "backend": "postgres", "items": [event_out(e, n) for e, n in rows]}


def _get_event(db: Session, p: Principal, event_id: uuid.UUID) -> SecurityEvent:
    e = db.get(SecurityEvent, event_id)
    if not e or e.organization_id != p.org_id:
        raise HTTPException(404, "Event not found")
    return e


@router.get("/{event_id}")
def get_event(event_id: uuid.UUID, p: Principal = Depends(require("events:read")), db: Session = Depends(get_db)):
    e = _get_event(db, p, event_id)
    alerts = db.execute(select(Alert.id, Alert.short_id, Alert.title, Alert.severity).join(AlertEvent)
                        .where(AlertEvent.event_id == e.id)).all()
    return event_out(e) | {"alerts": [{"id": str(a.id), "short_id": a.short_id, "title": a.title,
                                       "severity": a.severity.value} for a in alerts]}


@router.get("/{event_id}/related")
def related(event_id: uuid.UUID, minutes: int = Query(15, ge=1, le=1440),
            p: Principal = Depends(require("events:read")), db: Session = Depends(get_db)) -> dict:
    """Same source IP, destination IP or username within +-N minutes: the analyst's pivot view."""
    e = _get_event(db, p, event_id)
    pivots = []
    if e.src_ip:
        pivots += [SecurityEvent.src_ip == e.src_ip, SecurityEvent.dst_ip == e.src_ip]
    if e.username:
        pivots.append(SecurityEvent.username == e.username)
    if e.hostname:
        pivots.append(SecurityEvent.hostname == e.hostname)
    if not pivots:
        return {"items": []}
    w = timedelta(minutes=minutes)
    rows = db.scalars(select(SecurityEvent).where(
        SecurityEvent.organization_id == p.org_id, SecurityEvent.id != e.id,
        SecurityEvent.event_time.between(e.event_time - w, e.event_time + w), or_(*pivots))
        .order_by(SecurityEvent.event_time).limit(200))
    return {"pivot": {"src_ip": str(e.src_ip) if e.src_ip else None, "username": e.username,
                      "hostname": e.hostname}, "items": [event_out(x) for x in rows]}


@router.get("/entity/history")
def entity_history(value: str = Query(..., max_length=255), days: int = Query(7, ge=1, le=90),
                   p: Principal = Depends(require("events:read")), db: Session = Depends(get_db)) -> dict:
    """Event history for an IP or username: daily counts by category + recent events."""
    since = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        ipaddress.ip_address(value)
        cond = or_(SecurityEvent.src_ip == value, SecurityEvent.dst_ip == value)
    except ValueError:
        cond = SecurityEvent.username == value
    base = and_(SecurityEvent.organization_id == p.org_id, SecurityEvent.event_time >= since, cond)
    day = func.date_trunc("day", SecurityEvent.event_time)
    daily = db.execute(select(day, SecurityEvent.category, func.count()).where(base)
                       .group_by(day, SecurityEvent.category).order_by(day)).all()
    recent = db.scalars(select(SecurityEvent).where(base).order_by(SecurityEvent.event_time.desc()).limit(100))
    return {"value": value, "daily": [{"day": d.isoformat(), "category": c.value, "count": n} for d, c, n in daily],
            "recent": [event_out(x) for x in recent]}


@router.get("/lookup/incident/{short_id}")
def incident_lookup(short_id: int, p: Principal = Depends(require("incidents:read")),
                    db: Session = Depends(get_db)) -> dict:
    inc = db.scalar(select(Incident).where(Incident.organization_id == p.org_id, Incident.short_id == short_id))
    if not inc:
        raise HTTPException(404, "Incident not found")
    return {"id": str(inc.id), "short_id": inc.short_id, "title": inc.title}


@router.get("/export/csv")
def export_csv(p: Principal = Depends(require("events:read", "events:export")), db: Session = Depends(get_db),
               q: str | None = Query(None, max_length=200), start: datetime | None = None, end: datetime | None = None,
               ip: str | None = None, username: str | None = None, category: list[str] | None = Query(None),
               severity: list[str] | None = Query(None), limit: int = Query(5000, ge=1, le=50000)):
    """Authorized investigation export. Audited."""
    cond = _filters(p.org_id, start, end, q, ip, username, category, severity, None, None, None, None)
    rows = db.scalars(select(SecurityEvent).where(cond).order_by(SecurityEvent.event_time.desc()).limit(limit))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["event_time", "category", "action", "severity", "src_ip", "dst_ip", "protocol", "username",
                "hostname", "description", "origin", "event_id"])
    n = 0
    for e in rows:
        n += 1
        w.writerow([e.event_time.isoformat(), e.category.value, e.action, e.severity.value, e.src_ip, e.dst_ip,
                    e.protocol, e.username, e.hostname, e.description, e.origin.value, e.id])
    audit(db, p, "events.export", "events", None, details={"rows": n, "q": q, "ip": ip, "username": username})
    db.commit()
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=sentinelx-events.csv"})
