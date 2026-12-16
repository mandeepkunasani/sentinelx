"""Phase 11: incident lifecycle, assignment, evidence, playbooks, authorized response actions, reports."""
from tests.conftest import sshd, ts


def _incident(ctx):
    _, key = ctx.source("linux_auth", hostname="web01")
    ctx.ingest(key, [sshd(ts(3, i), False, "alice", "203.0.113.90", 41000 + i, host="web01") for i in range(10)])
    alert = ctx.alerts()[0]
    r = ctx.c.post("/api/v1/incidents", headers=ctx.h("security_investigator"), json={
        "title": "Brute force against web01", "severity": "high", "alert_ids": [alert["id"]]})
    assert r.status_code == 201, r.text
    return r.json(), alert


def test_full_lifecycle_with_checklist_and_report(ctx):
    inc, alert = _incident(ctx)
    h = ctx.h("security_investigator")
    d = ctx.c.get(f"/api/v1/incidents/{inc['id']}", headers=h).json()
    assert d["status"] == "new" and d["playbook_key"] == "suspicious_authentication" and d["checklist"]
    assert d["alerts"][0]["id"] == alert["id"]
    bad = ctx.c.post(f"/api/v1/incidents/{inc['id']}/transition", headers=h, json={"to": "closed"})
    assert bad.status_code == 409 and "Allowed: TRIAGED" in bad.json()["error"]["message"]
    for to in ("triaged", "investigating", "containment", "resolution"):
        r = ctx.c.post(f"/api/v1/incidents/{inc['id']}/transition", headers=h, json={"to": to})
        assert r.status_code == 200 and r.json()["status"] == to
    ctx.c.post(f"/api/v1/incidents/{inc['id']}/notes", headers=h, json={"body": "Source is a cloud VPS; blocked at edge by netops"})
    # Close needs resolution notes and a finished checklist (or explicit force).
    assert ctx.c.post(f"/api/v1/incidents/{inc['id']}/transition", headers=h, json={"to": "closed"}).status_code == 400
    r = ctx.c.post(f"/api/v1/incidents/{inc['id']}/transition", headers=h,
                   json={"to": "closed", "resolution_notes": "No successful login; source blocked."})
    assert r.status_code == 409
    for i in range(len(d["checklist"])):
        ctx.c.post(f"/api/v1/incidents/{inc['id']}/checklist/{i}", headers=h, json={"done": True})
    r = ctx.c.post(f"/api/v1/incidents/{inc['id']}/transition", headers=h,
                   json={"to": "closed", "resolution_notes": "No successful login; source blocked."})
    assert r.status_code == 200 and r.json()["closed_at"]
    timeline = ctx.c.get(f"/api/v1/incidents/{inc['id']}", headers=h).json()["timeline"]
    kinds = [t["kind"] for t in timeline]
    assert kinds.count("status_change") == 5 and "note" in kinds
    rep = ctx.c.get(f"/api/v1/incidents/{inc['id']}/report", headers=h)
    assert rep.status_code == 200 and f"# INC-{inc['short_id']}" in rep.text and "[x]" in rep.text


def test_analyst_cannot_close_or_execute_actions(ctx):
    inc, _ = _incident(ctx)
    h = ctx.h("soc_analyst")
    for to in ("triaged", "investigating", "resolution"):
        ctx.c.post(f"/api/v1/incidents/{inc['id']}/transition", headers=h, json={"to": to})
    r = ctx.c.post(f"/api/v1/incidents/{inc['id']}/transition", headers=h,
                   json={"to": "closed", "resolution_notes": "done done done", "force": True})
    assert r.status_code == 403
    r = ctx.c.post(f"/api/v1/incidents/{inc['id']}/actions", headers=h,
                   json={"action": "preserve_evidence", "reason": "keep it", "confirm": True})
    assert r.status_code == 403


def test_response_actions_need_confirmation_and_owned_target(ctx):
    inc, _ = _incident(ctx)
    h = ctx.h("security_investigator")
    url = f"/api/v1/incidents/{inc['id']}/actions"
    assert ctx.c.post(url, headers=h, json={"action": "request_credential_rotation", "target": "alice",
                                            "reason": "possible compromise"}).status_code == 400   # no confirm
    r = ctx.c.post(url, headers=h, json={"action": "request_host_isolation", "target": "someone-elses-server",
                                         "reason": "containment test", "confirm": True})
    assert r.status_code == 400 and "observed in your organization" in r.json()["error"]["message"]
    r = ctx.c.post(url, headers=h, json={"action": "request_credential_rotation", "target": "alice",
                                         "reason": "possible compromise", "confirm": True})
    assert r.status_code == 200 and r.json()["delivery"] == "recorded"
    r = ctx.c.post(url, headers=h, json={"action": "preserve_evidence", "reason": "before rotation", "confirm": True})
    assert r.json()["preserved_events"] >= 10
    ev = ctx.c.get(f"/api/v1/incidents/{inc['id']}", headers=h).json()["evidence_refs"]
    assert ev[-1]["kind"] == "manifest" and len(ev[-1]["items"][0]["sha256"]) == 64
    audit = ctx.c.get("/api/v1/admin/audit", headers=ctx.h(), params={"action": "incident.action"}).json()["items"]
    assert {a["outcome"] for a in audit} == {"success", "denied"}
    inbox = ctx.c.get("/api/v1/notifications", headers=ctx.h("security_admin")).json()["items"]
    assert any(n["kind"] == "incident.action_requested" for n in inbox)


def test_assignment_keeps_single_lead_and_notifies(ctx):
    inc, _ = _incident(ctx)
    h = ctx.h("security_investigator")
    for role in ("soc_analyst", "security_admin"):
        assert ctx.c.post(f"/api/v1/incidents/{inc['id']}/assign", headers=h,
                          json={"user_id": ctx.users[role], "role": "lead"}).status_code == 200
    d = ctx.c.get(f"/api/v1/incidents/{inc['id']}", headers=h).json()
    active_leads = [a for a in d["assignments"] if a["role"] == "lead" and a["unassigned_at"] is None]
    assert len(active_leads) == 1 and active_leads[0]["user_id"] == ctx.users["security_admin"]
    inbox = ctx.c.get("/api/v1/notifications", headers=ctx.h("soc_analyst")).json()
    assert any(n["kind"] == "incident.assigned" for n in inbox["items"]) and inbox["unread"] >= 1
