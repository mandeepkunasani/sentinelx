"""Phase 2 + 16: the database itself enforces the spec's safety rules,
so a bug in a service cannot silently violate them."""
import uuid

import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.core.rbac import PERMISSIONS, SYSTEM_ROLES, seed_rbac
from app.models import (Alert, AuditLog, DetectionModel, DetectionRule, Incident, IncidentAssignment,
                        ModelVersion, NetworkEvent, Organization, Role, SecurityEvent, User)
from app.models.base import (EventCategory, IncidentStatus, ModelStage, RuleType, Severity)
from tests.conftest import LATER, NOW, sha

EXPECTED_TABLES = {
    "users", "user_sessions", "organizations", "roles", "permissions", "security_sources", "security_events",
    "network_events", "detection_rules", "detection_models", "model_versions", "alerts", "alert_events",
    "incidents", "incident_assignments", "incident_notes", "threat_indicators", "threat_sources",
    "notifications", "audit_logs", "role_permissions", "incident_alerts",
}


def make_event(org, source, raw="r1", **kw):
    return SecurityEvent(organization_id=org.id, source_id=source.id, event_time=NOW,
                         category=EventCategory.AUTHENTICATION, action="login_failed", severity=Severity.LOW,
                         description="Failed password for admin", src_ip="10.0.0.5", username="admin",
                         dedup_hash=sha(raw), raw_ref="kafka:raw.security.events/0/1", **kw)


def expect_violation(db, obj_or_fn):
    with pytest.raises((IntegrityError, DBAPIError)):
        with db.begin_nested():
            obj_or_fn() if callable(obj_or_fn) else db.add(obj_or_fn)
            db.flush()


# ---------------------------------------------------------------- structure
def test_all_spec_tables_exist(engine):
    assert EXPECTED_TABLES <= set(inspect(engine).get_table_names())


def test_rbac_seed_is_idempotent_and_least_privilege(db):
    seed_rbac(db)  # second run must not duplicate
    assert db.scalar(text("select count(*) from permissions")) == len(PERMISSIONS)
    roles = {r.name: {p.code for p in r.permissions}
             for r in db.scalars(select(Role).where(Role.is_system))}
    assert set(roles) == set(SYSTEM_ROLES)
    assert all(p.endswith(":read") for p in roles["read_only_auditor"])
    assert "rules:write" not in roles["soc_analyst"]
    assert "models:approve" not in roles["soc_analyst"]
    assert "system:admin" not in roles["security_admin"]
    assert roles["super_admin"] == set(PERMISSIONS)


# ---------------------------------------------------------------- ingestion rules
def test_duplicate_event_rejected_within_org(db, org, source):
    db.add(make_event(org, source)); db.flush()
    expect_violation(db, make_event(org, source))


def test_same_event_allowed_in_different_org(db, org, source):
    other = Organization(name="Other", slug=f"other-{uuid.uuid4().hex[:6]}")
    db.add(other); db.flush()
    from app.models import SecuritySource
    from app.models.base import SourceType
    s2 = SecuritySource(organization_id=other.id, name="x", source_type=SourceType.LINUX_AUTH,
                        ingest_key_hash=sha("k2"))
    db.add(s2); db.flush()
    db.add(make_event(org, source)); db.add(make_event(other, s2)); db.flush()


def test_invalid_ip_rejected_by_inet_type(db, org, source):
    ev = make_event(org, source, raw="bad-ip")
    ev.src_ip = "999.1.1.1"
    expect_violation(db, ev)


def test_network_port_range_enforced(db, org, source):
    ev = make_event(org, source, raw="net"); db.add(ev); db.flush()
    expect_violation(db, NetworkEvent(event_id=ev.id, dst_port=70000))


def test_demo_data_is_labelled(db, org, source):
    ev = make_event(org, source, raw="o"); db.add(ev); db.flush(); db.refresh(ev)
    assert ev.origin.value == "ingested"   # default is real ingestion; synthetic must be explicit


# ---------------------------------------------------------------- identity
def test_email_unique_case_insensitive(db, org, analyst):
    expect_violation(db, User(organization_id=org.id, email="ANA@acme.example", full_name="Dup",
                              password_hash="x", role_id=analyst.role_id))


def test_audit_log_is_append_only(db, org):
    row = AuditLog(organization_id=org.id, action="alert.resolve", resource_type="alert", outcome="success")
    db.add(row); db.flush()
    expect_violation(db, lambda: db.execute(text("update audit_logs set outcome='denied' where id=:i"),
                                            {"i": row.id}))
    expect_violation(db, lambda: db.execute(text("delete from audit_logs where id=:i"), {"i": row.id}))


# ---------------------------------------------------------------- detection / ML governance
def test_ml_rule_must_reference_a_model(db, org):
    expect_violation(db, DetectionRule(organization_id=org.id, key="ml.x", name="x", rule_type=RuleType.ML,
                                       severity=Severity.MEDIUM, definition={}))


def _model(db, org):
    m = DetectionModel(organization_id=org.id, name="net-iforest", algorithm="isolation_forest", task="anomaly")
    db.add(m); db.flush()
    return m


def _version(m, n, **kw):
    return ModelVersion(model_id=m.id, version=n, artifact_uri=f"s3://models/{n}", artifact_sha256=sha(str(n)),
                        training_dataset="UNSW-NB15", feature_schema={"f": []}, **kw)


def test_production_model_requires_approval(db, org):
    m = _model(db, org)
    expect_violation(db, _version(m, 1, stage=ModelStage.PRODUCTION))


def test_only_one_production_version(db, org, analyst):
    m = _model(db, org)
    db.add(_version(m, 1, stage=ModelStage.PRODUCTION, approved_by_id=analyst.id, approved_at=NOW)); db.flush()
    expect_violation(db, _version(m, 2, stage=ModelStage.PRODUCTION, approved_by_id=analyst.id, approved_at=NOW))


# ---------------------------------------------------------------- alerts / incidents
def _alert(org, rule, **kw):
    base = dict(organization_id=org.id, short_id=1, rule_id=rule.id, rule_version=1, title="Brute force",
                severity=Severity.HIGH, risk_score=72, explanation={"failed_logins": 31, "threshold": 10},
                correlation_key="auth.bruteforce.v1|10.0.0.5", first_seen_at=NOW, last_seen_at=NOW)
    return Alert(**{**base, **kw})


def test_alert_risk_and_confidence_bounds(db, org, rule):
    expect_violation(db, _alert(org, rule, risk_score=140))
    expect_violation(db, _alert(org, rule, detector_confidence=1.7))


def test_resolved_alert_needs_timestamp(db, org, rule):
    from app.models.base import AlertStatus
    expect_violation(db, _alert(org, rule, status=AlertStatus.RESOLVED))


def test_incident_cannot_close_without_resolution(db, org):
    expect_violation(db, Incident(organization_id=org.id, short_id=1, title="x", severity=Severity.HIGH,
                                  status=IncidentStatus.CLOSED))


def test_incident_has_one_active_lead(db, org, analyst):
    inc = Incident(organization_id=org.id, short_id=7, title="Suspected compromise", severity=Severity.CRITICAL)
    db.add(inc); db.flush()
    db.add(IncidentAssignment(incident_id=inc.id, user_id=analyst.id)); db.flush()
    expect_violation(db, IncidentAssignment(incident_id=inc.id, user_id=analyst.id))
