"""Analytics Service (Phases 6 & 12): dashboard KPIs and charts computed from stored data only.
Every number here is derived from real rows; nothing is fabricated. Data `origin` is reported so
the UI can label synthetic/dataset traffic."""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import and_, case, func, select, text
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.deps import Principal, get_redis, require
from app.models import (Alert, DetectionModel, Incident, ModelVersion, NetworkEvent, SecurityEvent, SecuritySource)

router = APIRouter(prefix="/api/v1/analytics", tags=["analytics"])
BUCKETS = {"minute": "minute", "hour": "hour", "day": "day"}


def _range(start, end, default_hours=24):
    end = end or datetime.now(timezone.utc)
    return start or end - timedelta(hours=default_hours), end


STEP = {"minute": timedelta(minutes=1), "hour": timedelta(hours=1), "day": timedelta(days=1)}


def _trunc(t: datetime, b: str) -> datetime:
    t = t.astimezone(timezone.utc)
    if b == "day":
        return t.replace(hour=0, minute=0, second=0, microsecond=0)
    if b == "hour":
        return t.replace(minute=0, second=0, microsecond=0)
    return t.replace(second=0, microsecond=0)


def fill(rows: list[dict], start: datetime, end: datetime, b: str, keys: list[str]) -> list[dict]:
    """Zero-fill empty buckets so charts don't draw lines through periods with no data."""
    have = {r["t"]: r for r in rows}
    out, t = [], _trunc(start, b)
    if (end - start) / STEP[b] > 2000:          # safety cap
        return rows
    while t <= end:
        iso = t.isoformat()
        out.append(have.get(iso) or {"t": iso, **{k: 0 for k in keys}})
        t += STEP[b]
    return out


def _bucket(start, end) -> str:
    span = (end - start).total_seconds()
    return "minute" if span <= 3 * 3600 else "hour" if span <= 7 * 86400 else "day"


@router.get("/overview")
def overview(p: Principal = Depends(require("events:read")), db: Session = Depends(get_db),
             start: datetime | None = None, end: datetime | None = None) -> dict:
    start, end = _range(start, end)
    org = p.org_id
    ev = and_(SecurityEvent.organization_id == org, SecurityEvent.event_time.between(start, end))
    total = db.scalar(select(func.count()).select_from(SecurityEvent).where(ev))
    by_origin = dict(db.execute(select(SecurityEvent.origin, func.count()).where(ev)
                                .group_by(SecurityEvent.origin)).all())
    now = datetime.now(timezone.utc)
    last5 = db.scalar(select(func.count()).select_from(SecurityEvent).where(
        SecurityEvent.organization_id == org, SecurityEvent.ingested_at >= now - timedelta(minutes=5)))
    lat = db.execute(select(
        func.percentile_cont(0.5).within_group(func.extract("epoch", SecurityEvent.ingested_at - SecurityEvent.received_at)),
        func.percentile_cont(0.95).within_group(func.extract("epoch", SecurityEvent.ingested_at - SecurityEvent.received_at)))
        .where(SecurityEvent.organization_id == org, SecurityEvent.ingested_at >= now - timedelta(hours=1))).one()
    open_states = ("new", "acknowledged", "investigating", "escalated")
    al = and_(Alert.organization_id == org, Alert.created_at.between(start, end))
    sev = dict(db.execute(select(Alert.severity, func.count()).where(al).group_by(Alert.severity)).all())
    open_sev = dict(db.execute(select(Alert.severity, func.count()).where(
        Alert.organization_id == org, Alert.status.in_(open_states)).group_by(Alert.severity)).all())
    inc = dict(db.execute(select(Incident.status, func.count()).where(Incident.organization_id == org)
                          .group_by(Incident.status)).all())
    resolved_in_range = db.scalar(select(func.count()).select_from(Incident).where(
        Incident.organization_id == org, Incident.closed_at.between(start, end)))
    # False-positive rate from analyst outcomes (only reviewed alerts count).
    reviewed = db.execute(select(
        func.count().filter(Alert.status == "false_positive"),
        func.count().filter(Alert.status.in_(["resolved", "false_positive"]))).where(al)).one()
    fp_rate = reviewed[0] / reviewed[1] if reviewed[1] else None
    srcs = dict(db.execute(select(SecuritySource.health, func.count()).where(
        SecuritySource.organization_id == org, SecuritySource.is_enabled).group_by(SecuritySource.health)).all())
    prod = db.execute(select(DetectionModel.name, ModelVersion.version, ModelVersion.metrics).join(ModelVersion)
                      .where(DetectionModel.organization_id == org, ModelVersion.stage == "production")).all()
    mttr = db.scalar(select(func.avg(func.extract("epoch", Alert.resolved_at - Alert.created_at))).where(
        al, Alert.resolved_at.is_not(None)))
    return {
        "range": {"start": start.isoformat(), "end": end.isoformat()},
        "total_events": total, "events_by_origin": {k.value: v for k, v in by_origin.items()},
        "events_per_minute": round(last5 / 5, 2),
        "processing_latency_ms": {"p50": round(lat[0] * 1000, 1) if lat[0] is not None else None,
                                  "p95": round(lat[1] * 1000, 1) if lat[1] is not None else None,
                                  "window": "last hour, received -> stored"},
        "alerts_by_severity": {k.value: v for k, v in sev.items()},
        "open_alerts_by_severity": {k.value: v for k, v in open_sev.items()},
        "critical_alerts_open": sum(v for k, v in open_sev.items() if k.value == "critical"),
        "high_alerts_open": sum(v for k, v in open_sev.items() if k.value == "high"),
        "incidents_by_status": {k.value: v for k, v in inc.items()},
        "open_incidents": sum(v for k, v in inc.items() if k.value != "closed"),
        "resolved_incidents": resolved_in_range,
        "false_positive_rate": {"value": round(fp_rate, 4) if fp_rate is not None else None,
                                "reviewed_alerts": reviewed[1],
                                "basis": "analyst outcomes on alerts created in range"},
        "detection_accuracy": [{"model": n, "version": v, "f1": m.get("f1"), "precision": m.get("precision"),
                                "recall": m.get("recall"), "false_positive_rate": m.get("false_positive_rate"),
                                "basis": "offline held-out evaluation, not live accuracy"} for n, v, m in prod],
        "mean_time_to_resolve_minutes": round(mttr / 60, 1) if mttr else None,
        "sources": {k.value: v for k, v in srcs.items()},
        "active_sources": sum(v for k, v in srcs.items() if k.value == "healthy"),
    }


@router.get("/timeseries")
def timeseries(p: Principal = Depends(require("events:read")), db: Session = Depends(get_db),
               start: datetime | None = None, end: datetime | None = None,
               bucket: str | None = Query(None, pattern="^(minute|hour|day)$")) -> dict:
    start, end = _range(start, end)
    b = bucket or _bucket(start, end)
    org = p.org_id
    t = func.date_trunc(b, SecurityEvent.event_time).label("t")
    events = db.execute(select(t, SecurityEvent.category, func.count()).where(
        SecurityEvent.organization_id == org, SecurityEvent.event_time.between(start, end))
        .group_by(t, SecurityEvent.category).order_by(t)).all()
    ta = func.date_trunc(b, Alert.created_at).label("t")
    alerts = db.execute(select(ta, Alert.severity, func.count()).where(
        Alert.organization_id == org, Alert.created_at.between(start, end)).group_by(ta, Alert.severity).order_by(ta)).all()
    auth = db.execute(select(t, SecurityEvent.action, func.count()).where(
        SecurityEvent.organization_id == org, SecurityEvent.event_time.between(start, end),
        SecurityEvent.category == "authentication", SecurityEvent.action.in_(["login_success", "login_failed"]))
        .group_by(t, SecurityEvent.action).order_by(t)).all()
    ti = func.date_trunc(b, Incident.created_at).label("t")
    incidents = db.execute(select(ti, func.count()).where(Incident.organization_id == org,
                                                          Incident.created_at.between(start, end))
                           .group_by(ti).order_by(ti)).all()
    cats = db.execute(select(Alert.category, func.count()).where(Alert.organization_id == org,
                                                                 Alert.created_at.between(start, end))
                      .group_by(Alert.category).order_by(func.count().desc())).all()

    def pivot(rows, key_fn):
        out: dict = {}
        for ts, k, n in rows:
            out.setdefault(ts.isoformat(), {"t": ts.isoformat()})[key_fn(k)] = n
        return list(out.values())

    ev_rows, al_rows, au_rows = pivot(events, lambda c: c.value), pivot(alerts, lambda s: s.value), pivot(auth, str)
    event_cats = sorted({k for r in ev_rows for k in r if k != "t"})
    return {"bucket": b, "events": fill(ev_rows, start, end, b, event_cats) if ev_rows else [],
            "alerts": fill(al_rows, start, end, b, []) if al_rows else [],
            "authentication": fill(au_rows, start, end, b, ["login_success", "login_failed"]) if au_rows else [],
            "incidents": fill([{"t": ts.isoformat(), "count": n} for ts, n in incidents], start, end, b, ["count"])
            if incidents else [],
            "threat_categories": [{"category": c or "other", "count": n} for c, n in cats]}


@router.get("/network")
def network(p: Principal = Depends(require("events:read")), db: Session = Depends(get_db),
            start: datetime | None = None, end: datetime | None = None, top: int = Query(10, ge=3, le=50)) -> dict:
    start, end = _range(start, end)
    base = and_(SecurityEvent.organization_id == p.org_id, SecurityEvent.event_time.between(start, end),
                SecurityEvent.category == "network")
    b = _bucket(start, end)
    t = func.date_trunc(b, SecurityEvent.event_time).label("t")
    bytes_total = func.coalesce(NetworkEvent.bytes_out, 0) + func.coalesce(NetworkEvent.bytes_in, 0)
    failed = NetworkEvent.conn_state.in_(["S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"])
    timeline = db.execute(select(t, func.count(), func.sum(bytes_total), func.count().filter(failed))
                          .select_from(SecurityEvent).join(NetworkEvent).where(base).group_by(t).order_by(t)).all()
    pcol = func.coalesce(NetworkEvent.app_protocol, NetworkEvent.transport, "unknown").label("proto")
    proto = db.execute(select(pcol, func.count()).select_from(SecurityEvent).join(NetworkEvent).where(base)
                       .group_by(pcol).order_by(func.count().desc()).limit(12)).all()

    def top_by(col):
        return db.execute(select(func.host(col), func.count(), func.sum(bytes_total), func.count().filter(failed))
                          .select_from(SecurityEvent).join(NetworkEvent).where(base, col.is_not(None))
                          .group_by(col).order_by(func.count().desc()).limit(top)).all()

    ports = db.execute(select(NetworkEvent.dst_port, func.count()).select_from(SecurityEvent).join(NetworkEvent)
                       .where(base, NetworkEvent.dst_port.is_not(None)).group_by(NetworkEvent.dst_port)
                       .order_by(func.count().desc()).limit(top)).all()
    # Unusual connection behavior: sources whose distinct-port fan-out or failure ratio is high.
    unusual = db.execute(text("""
        SELECT host(e.src_ip) ip, count(*) conns, count(DISTINCT n.dst_port) ports, count(DISTINCT e.dst_ip) hosts,
               avg(CASE WHEN n.conn_state IN ('S0','REJ','RSTOS0','RSTRH','SH','SHR','OTH') THEN 1 ELSE 0 END) fail_ratio
        FROM security_events e JOIN network_events n ON n.event_id = e.id
        WHERE e.organization_id = :o AND e.event_time BETWEEN :s AND :e AND e.category = 'network'
        GROUP BY e.src_ip HAVING count(DISTINCT n.dst_port) >= 20 OR
            (count(*) >= 50 AND avg(CASE WHEN n.conn_state IN ('S0','REJ','RSTOS0','RSTRH','SH','SHR','OTH') THEN 1 ELSE 0 END) > 0.5)
        ORDER BY ports DESC, conns DESC LIMIT :n"""), {"o": p.org_id, "s": start, "e": end, "n": top}).all()
    net_alerts = db.scalars(select(Alert).where(Alert.organization_id == p.org_id, Alert.created_at.between(start, end),
                                                Alert.category.in_(["port_scan", "denial_of_service", "network_anomaly",
                                                                    "ml_anomaly", "threat_intel", "ids_alert"]))
                            .order_by(Alert.created_at.desc()).limit(20))
    row = lambda r: {"ip": r[0], "connections": r[1], "bytes": int(r[2] or 0), "failed": r[3]}  # noqa: E731
    return {"bucket": b,
            "timeline": fill([{"t": ts.isoformat(), "connections": n, "bytes": int(by or 0), "failed": f}
                              for ts, n, by, f in timeline], start, end, b, ["connections", "bytes", "failed"])
            if timeline else [],
            "protocols": [{"protocol": pr, "count": n} for pr, n in proto],
            "top_sources": [row(r) for r in top_by(SecurityEvent.src_ip)],
            "top_destinations": [row(r) for r in top_by(SecurityEvent.dst_ip)],
            "top_ports": [{"port": pt, "count": n} for pt, n in ports],
            "unusual_sources": [{"ip": r.ip, "connections": r.conns, "distinct_ports": r.ports,
                                 "distinct_hosts": r.hosts, "fail_ratio": round(float(r.fail_ratio), 3)} for r in unusual],
            "network_alerts": [{"id": str(a.id), "short_id": a.short_id, "title": a.title, "severity": a.severity.value,
                                "category": a.category, "created_at": a.created_at.isoformat()} for a in net_alerts],
            "geo_enrichment": "not enabled (no reliable GeoIP database configured)"}


@router.get("/live")
def live(p: Principal = Depends(require("events:read"))) -> dict:
    """Per-minute network counters maintained by the network-telemetry consumer (last 30 min)."""
    r = get_redis()
    now = datetime.now(timezone.utc)
    out = []
    for i in range(30, -1, -1):
        m = (now - timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M")
        h = r.hgetall(f"sx:net:{p.org_id}:{m}")
        out.append({"t": m, "connections": int(h.get("connections", 0)), "bytes": int(h.get("bytes", 0))})
    return {"minutes": out}


@router.get("/rules")
def rule_performance(p: Principal = Depends(require("rules:read")), db: Session = Depends(get_db),
                     days: int = Query(30, ge=1, le=365)) -> list[dict]:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    rows = db.execute(text("""
        SELECT r.key, r.name, count(a.id) alerts,
               count(a.id) FILTER (WHERE a.status = 'false_positive') fp,
               count(a.id) FILTER (WHERE a.status = 'resolved') resolved,
               avg(a.risk_score) avg_risk
        FROM detection_rules r LEFT JOIN alerts a ON a.rule_id = r.id AND a.created_at >= :s
        WHERE r.organization_id = :o GROUP BY r.id ORDER BY alerts DESC"""), {"o": p.org_id, "s": since}).all()
    return [{"key": r.key, "name": r.name, "alerts": r.alerts, "false_positives": r.fp, "resolved": r.resolved,
             "precision_reviewed": round(r.resolved / (r.resolved + r.fp), 3) if (r.resolved + r.fp) else None,
             "avg_risk": round(float(r.avg_risk), 1) if r.avg_risk is not None else None} for r in rows]


_ = case
