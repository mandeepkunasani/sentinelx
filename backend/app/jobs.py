"""Scheduled maintenance jobs (run by `python -m app.workers scheduler`, or on demand from admin)."""
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, delete, exists, select, text

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.models import Organization, SecurityEvent, SecuritySource
from app.models.base import SourceHealth

log = logging.getLogger("sentinelx.jobs")


def source_health() -> dict:
    """Degraded after 3x the expected interval without events, failing after 10x. Notifies on failure."""
    from app.services.notifications import notify_policy
    now = datetime.now(timezone.utc)
    changed = 0
    with SessionLocal() as db:
        for s in db.scalars(select(SecuritySource).where(SecuritySource.is_enabled)):
            if s.last_event_at is None:
                new = SourceHealth.UNKNOWN
            else:
                silent = (now - s.last_event_at).total_seconds()
                new = SourceHealth.FAILING if silent > 10 * s.expected_interval_seconds else \
                    SourceHealth.DEGRADED if silent > 3 * s.expected_interval_seconds else SourceHealth.HEALTHY
            if new != s.health:
                changed += 1
                if new == SourceHealth.FAILING:
                    notify_policy(db, s.organization_id, "source.failure", "high", f"Source '{s.name}' is failing",
                                  f"No events since {s.last_event_at:%Y-%m-%d %H:%M} UTC "
                                  f"(expected every {s.expected_interval_seconds}s).", "/admin/sources",
                                  f"source-fail:{s.id}:{now:%Y%m%d%H}")
                s.health = new
        db.commit()
    return {"changed": changed}


def retention() -> dict:
    """Delete events past raw retention unless they are alert evidence (kept for evidence retention)."""
    s = get_settings()
    now = datetime.now(timezone.utc)
    raw_cut, ev_cut = now - timedelta(days=s.raw_event_retention_days), now - timedelta(days=s.evidence_retention_days)
    from app.models import AlertEvent, Notification
    with SessionLocal() as db:
        evidence = exists().where(AlertEvent.event_id == SecurityEvent.id)
        r1 = db.execute(delete(SecurityEvent).where(SecurityEvent.event_time < raw_cut, ~evidence)
                        .execution_options(synchronize_session=False))
        n_notif = db.execute(delete(Notification).where(Notification.created_at < now - timedelta(days=90),
                                                        Notification.read_at.is_not(None))).rowcount
        # Audit purge: the immutability trigger is disabled only inside this transaction.
        db.execute(text("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_immutable"))
        n_audit = db.execute(text("DELETE FROM audit_logs WHERE occurred_at < :c"),
                             {"c": now - timedelta(days=s.audit_log_retention_days)}).rowcount
        db.execute(text("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_immutable"))
        db.execute(text("INSERT INTO audit_logs (action, resource_type, outcome, details) "
                        "VALUES ('retention.run', 'system', 'success', CAST(:d AS jsonb))"),
                   {"d": f'{{"events": {r1.rowcount}, "audit": {n_audit}, "notifications": {n_notif}}}'})
        db.commit()
    _ = ev_cut  # evidence rows are kept with their alert; alerts older than evidence retention are archived by ops
    return {"events_deleted": r1.rowcount, "audit_deleted": n_audit, "notifications_deleted": n_notif}


def intel_expire() -> dict:
    from app.services.intel import expire_indicators
    with SessionLocal() as db:
        n = expire_indicators(db)
        db.commit()
    return {"expired_deleted": n}


def intel_sync_due() -> dict:
    from app.models import ThreatSource
    from app.services.intel import sync_source
    now = datetime.now(timezone.utc)
    done = 0
    with SessionLocal() as db:
        for src in db.scalars(select(ThreatSource).where(ThreatSource.is_enabled, ThreatSource.provider == "http_feed")):
            if src.last_sync_at and now - src.last_sync_at < timedelta(minutes=src.refresh_interval_minutes):
                continue
            try:
                sync_source(db, src)
                done += 1
            except ValueError as e:
                log.warning("feed %s: %s", src.name, e)
            db.commit()
    return {"synced": done}


def baselines() -> dict:
    from app.services.ueba import rebuild_baselines
    with SessionLocal() as db:
        orgs = db.scalars(select(Organization.id)).all()
    return {"users": sum(rebuild_baselines(o) for o in orgs)}


def monitoring() -> dict:
    from app.ml.monitoring import run_monitoring
    return {"snapshots": len(run_monitoring())}


def emails() -> dict:
    from app.services.notifications import deliver_pending_emails
    return deliver_pending_emails()


JOBS = {"source_health": (source_health, 60), "emails": (emails, 15), "intel_sync": (intel_sync_due, 300),
        "intel_expire": (intel_expire, 3600), "monitoring": (monitoring, 3600), "retention": (retention, 86400),
        "baselines": (baselines, 86400)}
_ = and_
