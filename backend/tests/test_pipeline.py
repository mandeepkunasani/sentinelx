"""Phases 4-11 end to end through the real API + inline bus + Postgres + Redis.
Maps onto the spec's Phase 19 scenarios 1-9 (scenario 10 is in test_volume.py)."""
import json

from app.bus import InlineBus, T, deliver, envelope
from tests.conftest import sshd, ts


def test_scenario1_normal_authentication_no_alert(ctx):
    _, key = ctx.source("linux_auth")
    lines = [sshd(ts(30 - i), True, f"user{i % 5}", f"10.0.0.{i % 5 + 2}", 40000 + i) for i in range(30)]
    res = ctx.ingest(key, lines)
    assert res["accepted"] == 30 and not res["rejected"]
    assert ctx.alerts() == []


def test_scenario2_repeated_failed_logins_raise_explained_alert(ctx):
    _, key = ctx.source("linux_auth")
    lines = [sshd(ts(3, i), False, "root", "203.0.113.50", 30000 + i) for i in range(12)]
    ctx.ingest(key, lines)
    alerts = ctx.alerts()
    brute = [a for a in alerts if a["category"] == "brute_force"]
    assert len(brute) == 1, alerts
    a = ctx.c.get(f"/api/v1/alerts/{brute[0]['id']}", headers=ctx.h()).json()
    assert a["entity_value"] == "203.0.113.50" and a["severity"] in ("high", "critical")
    assert a["explanation"]["factors"]["observed"] >= 10 and a["explanation"]["factors"]["threshold"] == 10
    assert a["explanation"]["risk_breakdown"] and 0 <= a["risk_score"] <= 100
    assert "not the probability" in a["confidence_note"]
    assert len(a["events"]) >= 10 and all(e["origin"] == "synthetic" for e in a["events"])
    assert a["rule"]["key"] == "auth.bruteforce.v1"


def test_success_after_failures_is_critical_correlation(ctx):
    _, key = ctx.source("linux_auth")
    lines = [sshd(ts(5, i * 5), False, "svc_backup", "198.51.100.23", 31000 + i) for i in range(6)]
    lines.append(sshd(ts(4), True, "svc_backup", "198.51.100.23", 31999))
    ctx.ingest(key, lines)
    comp = [a for a in ctx.alerts() if a["category"] == "credential_compromise"]
    assert comp and comp[0]["severity"] == "critical" and comp[0]["entity_value"] == "svc_backup"


def test_scenario3_port_scan_detected_from_zeek(ctx):
    _, key = ctx.source("zeek")
    base = ts(2).timestamp()
    flows = [{"ts": base + i * 0.2, "uid": f"C{i}", "id.orig_h": "172.16.9.9", "id.orig_p": 40000 + i,
              "id.resp_h": "10.2.0.5", "id.resp_p": 20 + i, "proto": "tcp", "conn_state": "REJ",
              "orig_bytes": 0, "resp_bytes": 0} for i in range(40)]
    ctx.ingest(key, flows)
    scans = [a for a in ctx.alerts() if a["category"] == "port_scan"]
    assert len(scans) == 1 and scans[0]["entity_value"] == "172.16.9.9"
    net = ctx.c.get("/api/v1/analytics/network", headers=ctx.h()).json()
    assert net["unusual_sources"][0]["ip"] == "172.16.9.9"
    assert net["top_ports"] and net["protocols"]


def test_scenario4_duplicate_ingestion_is_idempotent(ctx):
    _, key = ctx.source("linux_auth")
    lines = [sshd(ts(10, i), True, "dup", "10.9.9.9", 20000 + i) for i in range(5)]
    ctx.ingest(key, lines)
    ctx.ingest(key, lines)                       # same batch again
    ctx.ingest(key, lines + lines)               # and duplicates inside one batch
    r = ctx.c.get("/api/v1/events/search", headers=ctx.h(), params={"username": "dup"}).json()
    assert r["total"] == 5


def test_duplicate_alert_suppression_merges_occurrences(ctx):
    _, key = ctx.source("linux_auth")
    for burst in range(3):
        ctx.ingest(key, [sshd(ts(4, burst * 61 + i), False, "admin", "203.0.113.77", 32000 + burst * 100 + i)
                         for i in range(11)])
        from app.core.deps import get_redis
        for k in get_redis().scan_iter("sx:cool:*"):   # simulate the 60 s re-emit cooldown elapsing
            get_redis().delete(k)
    brute = [a for a in ctx.alerts() if a["category"] == "brute_force" and a["entity_value"] == "203.0.113.77"]
    assert len(brute) == 1 and brute[0]["occurrence_count"] >= 2


def test_scenario6_invalid_payloads_rejected_and_kept(ctx):
    _, key = ctx.source("linux_auth")
    res = ctx.ingest(key, ["garbage line", "", 42, sshd(ts(1), True, "ok", "10.0.0.1")])
    assert res["accepted"] == 1 and len(res["rejected"]) == 3
    reasons = {r["index"]: r["reason"] for r in res["rejected"]}
    assert "syslog" in reasons[0] and "empty" in reasons[1]
    dl = ctx.c.get("/api/v1/admin/dead-letters", headers=ctx.h()).json()["items"]
    assert any(d["topic"] == "ingest.rejected" for d in dl)          # not silently discarded
    assert ctx.c.post("/api/v1/ingest/events", headers={"X-Source-Key": "bad"},
                      json={"events": ["x"]}).status_code == 401
    assert ctx.c.post("/api/v1/ingest/events", headers={"X-Source-Key": key}, json={"events": []}).status_code == 422


def test_scenario7_threat_intel_match_and_outage(ctx, monkeypatch):
    srcs = ctx.c.get("/api/v1/intel/sources", headers=ctx.h()).json()
    ctx.c.post("/api/v1/intel/indicators", headers=ctx.h(), json={
        "source_id": srcs[0]["id"], "value": "203.0.113.200", "reputation": "malicious", "confidence": 90})
    _, key = ctx.source("zeek")
    flow = {"ts": ts(1).timestamp(), "uid": "Cx", "id.orig_h": "10.1.0.20", "id.orig_p": 5000,
            "id.resp_h": "203.0.113.200", "id.resp_p": 443, "proto": "tcp", "conn_state": "SF"}
    ctx.ingest(key, [flow])
    intel = [a for a in ctx.alerts() if a["category"] == "threat_intel"]
    assert intel and intel[0]["entity_value"] == "203.0.113.200" and intel[0]["severity"] in ("high", "critical")
    look = ctx.c.get("/api/v1/intel/lookup", headers=ctx.h(), params={"value": "203.0.113.200"}).json()
    assert look["matches"][0]["confidence"] == 90 and look["related_alerts"] and "never blocks" in look["note"]

    # Intel service down: detection keeps working with the remaining rules.
    import app.services.intel as intel_mod

    def boom(*a, **k):
        raise ConnectionError("intel down")
    monkeypatch.setattr(intel_mod, "lookup_many", boom)
    _, k2 = ctx.source("linux_auth")
    ctx.ingest(k2, [sshd(ts(2, i), False, "root", "198.51.100.99", 33000 + i) for i in range(10)])
    assert any(a["entity_value"] == "198.51.100.99" for a in ctx.alerts())


def test_scenario8_ml_unavailable_falls_back_to_rules(ctx, monkeypatch):
    import app.ml.inference as inf

    def down(*a, **k):
        raise ConnectionError("ml down")
    monkeypatch.setattr(inf, "score_local_batch", down)
    _, key = ctx.source("zeek")
    base = ts(1).timestamp()
    ctx.ingest(key, [{"ts": base + i * 0.1, "uid": f"M{i}", "id.orig_h": "172.16.7.7", "id.orig_p": 1000 + i,
                      "id.resp_h": "10.2.0.1", "id.resp_p": 100 + i, "proto": "tcp", "conn_state": "S0"}
                     for i in range(30)])
    assert any(a["category"] == "port_scan" for a in ctx.alerts())


def test_scenario9_false_positive_feedback_tunes_rule(ctx):
    _, key = ctx.source("linux_auth")
    rules = {r["key"]: r for r in ctx.c.get("/api/v1/admin/rules", headers=ctx.h()).json()}
    for n in range(5):
        ip = f"192.0.2.{n + 10}"
        ctx.ingest(key, [sshd(ts(6, n * 10 + i * 0.5), False, "scanner_svc", ip, 34000 + n * 50 + i) for i in range(10)])
    alerts = [a for a in ctx.alerts() if a["category"] == "brute_force"]
    assert len(alerts) == 5
    for a in alerts:
        r = ctx.c.post(f"/api/v1/alerts/{a['id']}/resolve", headers=ctx.h("soc_analyst"),
                       json={"outcome": "false_positive", "resolution": "Authorized vulnerability scanner"})
        assert r.status_code == 200, r.text
    rule = next(r for r in ctx.c.get("/api/v1/admin/rules", headers=ctx.h()).json()
                if r["key"] == "auth.bruteforce.v1")
    assert rule["tuning"]["fp"] == 5 and rule["tuning"]["suggestion"]["threshold"] > 10
    # Not auto-applied: threshold unchanged until an admin applies it.
    assert rule["definition"]["threshold"] == rules["auth.bruteforce.v1"]["definition"]["threshold"]
    applied = ctx.c.post(f"/api/v1/admin/rules/{rule['id']}/apply-suggestion", headers=ctx.h()).json()
    assert applied["definition"]["threshold"] > 10 and applied["version"] == 2
    ov = ctx.c.get("/api/v1/analytics/overview", headers=ctx.h()).json()
    assert ov["false_positive_rate"]["value"] == 1.0


def test_ueba_new_source_ip_after_baseline(ctx):
    _, key = ctx.source("linux_auth")
    hist = [sshd(ts(60 * 24 - i * 30), True, "carol", "10.5.5.5", 35000 + i) for i in range(25)]
    ctx.ingest(key, hist)
    assert not [a for a in ctx.alerts() if a["category"] == "behavior_anomaly"]
    ctx.ingest(key, [sshd(ts(1), True, "carol", "203.0.113.150", 36000)])
    ueba = [a for a in ctx.alerts() if a["category"] == "behavior_anomaly"]
    assert any("never-seen IP" in a["title"] for a in ueba)
    a = next(a for a in ueba if "never-seen IP" in a["title"])
    ctx.c.post(f"/api/v1/alerts/{a['id']}/resolve", headers=ctx.h(), json={"outcome": "false_positive",
                                                                          "resolution": "User travelling"})
    from app.core.db import SessionLocal
    from app.models import EntityBaseline
    with SessionLocal() as db:
        b = db.query(EntityBaseline).filter_by(entity_value="carol").one()
        assert "203.0.113.150" in b.stats["allow"]["new_source_ip"]


def test_scenario5_consumer_interruption_retry_then_dlq_and_replay(ctx):
    calls = {"n": 0}

    def flaky(env):
        calls["n"] += 1
        if calls["n"] < 3:
            raise ConnectionError("broker connection reset")

    env = envelope(T.RAW, None, "k", [{"x": 1}])
    assert deliver("test:flaky", flaky, T.RAW, env, delays=[0, 0, 0]) is True and calls["n"] == 3

    def broken(env):
        raise TimeoutError("downstream unavailable")
    org_id = ctx.c.get("/api/v1/auth/me", headers=ctx.h()).json()["organization_id"]
    env = envelope(T.NORMALIZED, org_id, "k", [{"id": "e1"}])
    assert deliver("test:broken", broken, T.NORMALIZED, env, delays=[0, 0]) is False
    dl = ctx.c.get("/api/v1/admin/dead-letters", headers=ctx.h()).json()["items"]
    item = next(d for d in dl if d["handler"] == "test:broken")
    assert item["attempts"] == 3 and item["error_type"] == "TimeoutError"
    # Replay re-publishes the exact payload on its original topic.
    r = ctx.c.post(f"/api/v1/admin/dead-letters/{item['id']}/replay", headers=ctx.h())
    assert r.status_code == 200 and r.json()["status"] == "replayed"


def test_inline_bus_preserves_fifo_order():
    seen = []
    bus = InlineBus(retry_delays=[])
    bus.subscribe("a", "g", lambda e: (seen.append(("a", e["items"][0])), bus.publish("b", envelope("b", None, None, [e["items"][0]]))))
    bus.subscribe("b", "g", lambda e: seen.append(("b", e["items"][0])))
    bus.publish("a", envelope("a", None, None, [1]))
    assert seen == [("a", 1), ("b", 1)]


def test_alert_workflow_and_invalid_transition(ctx):
    _, key = ctx.source("linux_auth")
    ctx.ingest(key, [sshd(ts(2, i), False, "root", "203.0.113.61", 37000 + i) for i in range(10)])
    a = ctx.alerts()[0]
    h = ctx.h("soc_analyst")
    assert ctx.c.post(f"/api/v1/alerts/{a['id']}/acknowledge", headers=h).json()["status"] == "acknowledged"
    ctx.c.post(f"/api/v1/alerts/{a['id']}/comments", headers=h, json={"body": "Looking at sshd logs"})
    assert ctx.c.post(f"/api/v1/alerts/{a['id']}/assign", headers=h,
                      json={"user_id": ctx.users["read_only_auditor"]}).status_code == 400
    r = ctx.c.post(f"/api/v1/alerts/{a['id']}/assign", headers=h, json={"user_id": ctx.users["security_investigator"]})
    assert r.status_code == 200
    inbox = ctx.c.get("/api/v1/notifications", headers=ctx.h("security_investigator")).json()
    assert any(n["kind"] == "alert.assigned" for n in inbox["items"])
    esc = ctx.c.post(f"/api/v1/alerts/{a['id']}/escalate", headers=ctx.h("security_investigator"),
                     json={"comment": "Same IP hit 3 hosts", "create_incident": True}).json()
    assert esc["status"] == "escalated" and esc["incident_id"]
    detail = ctx.c.get(f"/api/v1/alerts/{a['id']}", headers=h).json()
    actions = [x["action"] for x in detail["history"]]
    assert actions[:1] == ["created"] and "comment" in actions and "assigned" in actions
    assert detail["incidents"][0]["id"] == esc["incident_id"]
    r = ctx.c.post(f"/api/v1/alerts/{a['id']}/status", headers=h, json={"status": "acknowledged"})
    assert r.status_code == 409


def test_search_filters_related_and_export(ctx):
    _, key = ctx.source("linux_auth")
    ctx.ingest(key, [sshd(ts(3, i), i % 2 == 0, "dave", "10.7.7.7", 38000 + i) for i in range(6)])
    r = ctx.c.get("/api/v1/events/search", headers=ctx.h("soc_analyst"),
                  params={"ip": "10.7.7.7", "category": "authentication", "q": "dave"}).json()
    assert r["total"] == 6 and r["backend"] == "postgres"
    rel = ctx.c.get(f"/api/v1/events/{r['items'][0]['id']}/related", headers=ctx.h()).json()
    assert len(rel["items"]) == 5
    hist = ctx.c.get("/api/v1/events/entity/history", headers=ctx.h(), params={"value": "dave"}).json()
    assert sum(d["count"] for d in hist["daily"]) == 6
    csv_r = ctx.c.get("/api/v1/events/export/csv", headers=ctx.h("soc_analyst"), params={"username": "dave"})
    assert csv_r.status_code == 200 and csv_r.text.count("\n") == 7
    assert ctx.c.get("/api/v1/events/export/csv", headers=ctx.h("read_only_auditor")).status_code == 403
    assert ctx.c.get("/api/v1/events/search", headers=ctx.h(), params={"ip": "not-an-ip"}).status_code == 400


def test_file_ingestion_ndjson(ctx):
    _, key = ctx.source("suricata")
    lines = "\n".join(json.dumps({"timestamp": ts(1, i).isoformat(), "event_type": "alert", "src_ip": "10.0.3.3",
                                  "src_port": 1, "dest_ip": "10.0.3.4", "dest_port": 80, "proto": "TCP",
                                  "alert": {"signature": "ET POLICY test", "severity": 1}}) for i in range(3))
    r = ctx.c.post("/api/v1/ingest/file", headers={"X-Source-Key": key},
                   files={"file": ("eve.json", lines.encode(), "application/x-ndjson")})
    assert r.status_code == 202 and r.json()["accepted"] == 3
    assert any(a["category"] == "ids_alert" for a in ctx.alerts())


def test_dashboard_overview_uses_real_data(ctx):
    _, key = ctx.source("linux_auth")
    ctx.ingest(key, [sshd(ts(5, i), True, "erin", "10.8.8.8", 39000 + i) for i in range(4)], origin="ingested")
    ov = ctx.c.get("/api/v1/analytics/overview", headers=ctx.h()).json()
    assert ov["total_events"] == 4 and ov["events_by_origin"] == {"ingested": 4}
    assert ov["processing_latency_ms"]["p50"] is not None
    tsr = ctx.c.get("/api/v1/analytics/timeseries", headers=ctx.h()).json()
    assert sum(b.get("authentication", 0) for b in tsr["events"]) == 4
