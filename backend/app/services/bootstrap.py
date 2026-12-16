"""Default content for a new organization: detection rules, logical ML models, notification
policies and a manual threat-intel source. Admins can edit or disable all of it."""
from sqlalchemy.orm import Session

from app.models import DetectionModel, DetectionRule, Organization, ThreatSource
from app.models.base import RuleType, Severity
from app.services.notifications import DEFAULT_POLICIES

AUTH_FAIL = {"category": "authentication", "action": "login_failed"}

DEFAULT_RULES = [
    dict(key="auth.bruteforce.v1", name="Brute-force-like authentication", type=RuleType.THRESHOLD,
         severity=Severity.HIGH, mitre=["T1110.001"],
         desc="Many failed logins from one source IP in a short window.",
         d={"match": AUTH_FAIL, "group_by": "src_ip", "window_seconds": 300, "threshold": 10}),
    dict(key="auth.spray.v1", name="Password-spray-like activity", type=RuleType.THRESHOLD, severity=Severity.HIGH,
         mitre=["T1110.003"], desc="One source IP failing logins across many distinct usernames.",
         d={"match": AUTH_FAIL, "group_by": "src_ip", "window_seconds": 600, "threshold": 5, "distinct": "username"}),
    dict(key="auth.success_after_failures.v1", name="Successful login after repeated failures",
         type=RuleType.CORRELATION, severity=Severity.CRITICAL, mitre=["T1110", "T1078"],
         desc="An account logs in successfully after many failures in the preceding window: possible compromise.",
         d={"match": {"category": "authentication", "action": "login_success"}, "group_by": "username",
            "prior": {"match": AUTH_FAIL, "window_seconds": 900, "threshold": 5}}),
    dict(key="net.portscan.v1", name="Port-scan-like traffic", type=RuleType.THRESHOLD, severity=Severity.MEDIUM,
         mitre=["T1046"], desc="One source touching many distinct destination ports quickly.",
         d={"match": {"category": "network"}, "group_by": "src_ip", "window_seconds": 60, "threshold": 25,
            "distinct": "network.dst_port"}),
    dict(key="net.dos.v1", name="Denial-of-service-like connection volume", type=RuleType.THRESHOLD,
         severity=Severity.HIGH, mitre=["T1498", "T1499"], desc="Very high connection rate to one destination.",
         d={"match": {"category": "network"}, "group_by": "dst_ip", "window_seconds": 60, "threshold": 1000}),
    dict(key="net.conn_failures.v1", name="Excessive failed connections", type=RuleType.THRESHOLD,
         severity=Severity.LOW, mitre=["T1046"], desc="Many rejected / unanswered connections from one source.",
         d={"match": {"category": "network", "network.conn_state": ["S0", "REJ", "RSTOS0", "SH", "OTH"]},
            "group_by": "src_ip", "window_seconds": 300, "threshold": 100}),
    dict(key="ids.suricata_high.v1", name="High-severity IDS alert", type=RuleType.THRESHOLD, severity=Severity.HIGH,
         mitre=[], desc="Suricata signature with high severity.",
         d={"match": {"category": "ids", "action": "ids_alert", "severity_gte": "high"}, "group_by": "src_ip",
            "window_seconds": 3600, "threshold": 1}),
    dict(key="ids.suricata_medium.v1", name="Repeated medium-severity IDS alerts", type=RuleType.THRESHOLD,
         severity=Severity.MEDIUM, mitre=[], desc="Several medium-severity Suricata alerts from one source.",
         d={"match": {"category": "ids", "action": "ids_alert", "severity": "medium"}, "group_by": "src_ip",
            "window_seconds": 900, "threshold": 5}),
    dict(key="intel.ip_match.v1", name="Traffic with known-bad IP (threat intel)", type=RuleType.INDICATOR_MATCH,
         severity=Severity.MEDIUM, mitre=[], desc="Source or destination IP matches a threat-intel indicator.",
         d={"fields": ["src_ip", "dst_ip"], "min_confidence": 50}),
    dict(key="web.scanner_like.v1", name="Web content discovery / scanner-like requests", type=RuleType.THRESHOLD,
         severity=Severity.MEDIUM, mitre=["T1595.003"], desc="Many 404s or suspicious paths from one client.",
         d={"match": {"category": "web", "action": "http_not_found"}, "group_by": "src_ip", "window_seconds": 60,
            "threshold": 40}),
    dict(key="web.suspicious_path.v1", name="Suspicious web request path", type=RuleType.THRESHOLD,
         severity=Severity.LOW, mitre=["T1190"], desc="Path traversal / injection / sensitive-file probes.",
         d={"match": {"category": "web", "fields.suspicious_path": True}, "group_by": "src_ip",
            "window_seconds": 300, "threshold": 3}),
    dict(key="win.lockout.v1", name="Windows account lockout", type=RuleType.THRESHOLD, severity=Severity.MEDIUM,
         mitre=["T1110"], desc="Account locked out (4740).",
         d={"match": {"action": "account_locked"}, "group_by": "username", "window_seconds": 3600, "threshold": 1}),
    dict(key="win.priv_group_add.v1", name="Account added to a security group", type=RuleType.THRESHOLD,
         severity=Severity.MEDIUM, mitre=["T1098"], desc="Group membership change (4728/4732).",
         d={"match": {"action": "group_member_added"}, "group_by": "hostname", "window_seconds": 3600, "threshold": 1}),
    dict(key="win.log_cleared.v1", name="Security audit log cleared", type=RuleType.THRESHOLD,
         severity=Severity.HIGH, mitre=["T1070.001"], desc="Event 1102: audit log cleared.",
         d={"match": {"action": "audit_log_cleared"}, "group_by": "hostname", "window_seconds": 3600, "threshold": 1}),
    dict(key="linux.sudo_failures.v1", name="Repeated sudo failures", type=RuleType.THRESHOLD, severity=Severity.MEDIUM,
         mitre=["T1548.003"], desc="A user repeatedly failing sudo.",
         d={"match": {"action": "sudo_failed"}, "group_by": "username", "window_seconds": 600, "threshold": 3}),
    dict(key="app.error_burst.v1", name="Application error burst", type=RuleType.THRESHOLD, severity=Severity.LOW,
         mitre=[], desc="Burst of error-level application logs from one service.",
         d={"match": {"category": "application", "severity_gte": "medium"}, "group_by": "hostname",
            "window_seconds": 300, "threshold": 50}),
    dict(key="ueba.login_time.v1", name="Login at an unusual time for this user", type=RuleType.BEHAVIORAL,
         severity=Severity.LOW, mitre=["T1078"], desc="Successful login in an hour this user rarely uses.",
         d={"detector": "login_time", "min_history": 20, "min_hour_probability": 0.02}),
    dict(key="ueba.new_source_ip.v1", name="Login from a new source IP", type=RuleType.BEHAVIORAL,
         severity=Severity.LOW, mitre=["T1078"], desc="Successful login from an IP never seen for this user.",
         d={"detector": "new_source_ip", "min_history": 20}),
    dict(key="ueba.new_device.v1", name="Login on a new device", type=RuleType.BEHAVIORAL, severity=Severity.LOW,
         mitre=["T1078"], desc="Successful login on a host/workstation never used by this user.",
         d={"detector": "new_device", "min_history": 20}),
    dict(key="ueba.failed_spike.v1", name="Failed-login spike vs baseline", type=RuleType.BEHAVIORAL,
         severity=Severity.MEDIUM, mitre=["T1110"], desc="Today's failed logins far above this user's baseline.",
         d={"detector": "failed_spike", "spike_min": 10, "spike_sigma": 3.0}),
]

ML_RULE = dict(key="ml.network_anomaly.v1", name="ML network detection", type=RuleType.ML, severity=Severity.MEDIUM,
               mitre=[], desc="Production ML model flags a flow as attack-like. Inactive until a model version is "
                              "approved for production.", d={"min_confidence": 0.0})


def bootstrap_organization(db: Session, org: Organization) -> None:
    for r in DEFAULT_RULES:
        db.add(DetectionRule(organization_id=org.id, key=r["key"], name=r["name"], description=r["desc"],
                             rule_type=r["type"], severity=r["severity"], definition=r["d"],
                             mitre_techniques=r["mitre"]))
    from app.ml.train import MODEL_SPECS
    models = {}
    for name, (algo, task) in MODEL_SPECS.items():
        m = DetectionModel(organization_id=org.id, name=name, algorithm=algo, task=task,
                           description=f"{algo.replace('_', ' ')} on network flow features ({task})")
        db.add(m)
        models[name] = m
    db.flush()
    db.add(DetectionRule(organization_id=org.id, key=ML_RULE["key"], name=ML_RULE["name"], description=ML_RULE["desc"],
                         rule_type=ML_RULE["type"], severity=ML_RULE["severity"], definition=ML_RULE["d"],
                         mitre_techniques=[], detection_model_id=models["network-xgboost"].id))
    db.add(ThreatSource(organization_id=org.id, name="Internal watchlist", provider="manual",
                        reference_url="https://example.invalid/internal-watchlist", default_confidence=70))
    org.settings = {**(org.settings or {}), "notification_policies": DEFAULT_POLICIES}
