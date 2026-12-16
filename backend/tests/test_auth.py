"""Phase 3 + 18: authentication, sessions, MFA, RBAC, audit, input validation."""
import pyotp

from tests.conftest import PASSWORD


def test_login_returns_tokens_and_me(ctx):
    r = ctx.c.get("/api/v1/auth/me", headers=ctx.h())
    assert r.status_code == 200
    assert r.json()["role"] == "super_admin" and "system:admin" in r.json()["permissions"]


def test_wrong_password_and_unknown_user_look_identical(ctx):
    a = ctx.login(f"root@{ctx.slug}.example.com", "Wrong!Password123")
    b = ctx.login(f"nobody@{ctx.slug}.example.com", "Wrong!Password123")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_lockout_after_repeated_failures(ctx):
    email = f"soc_analyst@{ctx.slug}.example.com"
    for _ in range(5):
        ctx.login(email, "Wrong!Password123")
    assert ctx.login(email).status_code == 401          # correct password now refused: locked
    ctx.c.post(f"/api/v1/admin/users/{ctx.users['soc_analyst']}/unlock", headers=ctx.h())
    assert ctx.login(email).status_code == 200


def test_refresh_rotation_and_reuse_detection(ctx):
    tok = ctx.login(f"root@{ctx.slug}.example.com").json()
    r1 = ctx.c.post("/api/v1/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert r1.status_code == 200
    # Presenting the *old* refresh token again = theft signal: the whole session is revoked.
    r2 = ctx.c.post("/api/v1/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert r2.status_code == 401 and "reuse" in r2.json()["error"]["message"]
    r3 = ctx.c.post("/api/v1/auth/refresh", json={"refresh_token": r1.json()["refresh_token"]})
    assert r3.status_code == 401
    assert ctx.c.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {r1.json()['access_token']}"}).status_code == 401


def test_logout_revokes_access_token(ctx):
    tok = ctx.login(f"root@{ctx.slug}.example.com").json()
    h = {"Authorization": f"Bearer {tok['access_token']}"}
    assert ctx.c.post("/api/v1/auth/logout", headers=h).status_code == 204
    assert ctx.c.get("/api/v1/auth/me", headers=h).status_code == 401


def test_mfa_enrolment_and_login(ctx):
    h = ctx.h("soc_analyst")
    secret = ctx.c.post("/api/v1/auth/mfa/setup", headers=h).json()["secret"]
    assert ctx.c.post("/api/v1/auth/mfa/enable", headers=h, json={"code": "000000"}).status_code == 400
    assert ctx.c.post("/api/v1/auth/mfa/enable", headers=h, json={"code": pyotp.TOTP(secret).now()}).status_code == 200
    step1 = ctx.login(f"soc_analyst@{ctx.slug}.example.com").json()
    assert step1["mfa_required"] and "access_token" not in step1
    bad = ctx.c.post("/api/v1/auth/mfa/verify", json={"mfa_token": step1["mfa_token"], "code": "123456"})
    assert bad.status_code == 401
    ok = ctx.c.post("/api/v1/auth/mfa/verify", json={"mfa_token": step1["mfa_token"],
                                                     "code": pyotp.TOTP(secret).now()})
    assert ok.status_code == 200 and ok.json()["access_token"]
    sessions = ctx.c.get("/api/v1/auth/sessions", headers=h).json()
    assert any(s["mfa_verified"] for s in sessions)


def test_weak_password_rejected(ctx):
    r = ctx.c.post("/api/v1/admin/users", headers=ctx.h(), json={
        "email": f"weak@{ctx.slug}.example.com", "full_name": "W", "role": "soc_analyst", "password": "password"})
    assert r.status_code == 422


def test_rbac_matrix(ctx):
    cases = [
        ("read_only_auditor", "GET", "/api/v1/alerts", 200),
        ("read_only_auditor", "GET", "/api/v1/admin/audit", 200),
        ("read_only_auditor", "POST", "/api/v1/admin/rules", 403),
        ("read_only_auditor", "POST", "/api/v1/incidents", 403),
        ("soc_analyst", "POST", "/api/v1/admin/rules", 403),
        ("soc_analyst", "POST", "/api/v1/admin/users", 403),
        ("soc_analyst", "GET", "/api/v1/admin/audit", 200),
        ("soc_analyst", "POST", "/api/v1/models/train", 403),
        ("security_admin", "GET", "/api/v1/admin/users", 200),
        ("security_admin", "POST", "/api/v1/admin/maintenance/retention", 403),  # needs system:admin
    ]
    for role, method, path, want in cases:
        r = ctx.c.request(method, path, headers=ctx.h(role), json={})
        got = r.status_code if r.status_code in (200, 403) else (200 if r.status_code in (400, 404, 409, 422) else r.status_code)
        assert got == want, f"{role} {method} {path}: {r.status_code} {r.text[:120]}"


def test_denied_access_is_audited(ctx):
    ctx.c.post("/api/v1/admin/rules", headers=ctx.h("read_only_auditor"), json={})
    rows = ctx.c.get("/api/v1/admin/audit", headers=ctx.h(), params={"action": "authz.denied"}).json()["items"]
    assert rows and rows[0]["outcome"] == "denied"


def test_privilege_escalation_blocked(ctx):
    # security_admin can't mint a super_admin, nor grant a custom role permissions it lacks.
    r = ctx.c.post("/api/v1/admin/users", headers=ctx.h("security_admin"), json={
        "email": f"x@{ctx.slug}.example.com", "full_name": "X", "role": "super_admin", "password": PASSWORD})
    assert r.status_code == 403
    r = ctx.c.post("/api/v1/admin/roles", headers=ctx.h("security_admin"),
                   json={"name": "sneaky", "permissions": ["system:admin"]})
    assert r.status_code == 403


def test_tenant_isolation(ctx, client):
    other = __import__("tests.conftest", fromlist=["Ctx"])
    _ = other
    sid, key = ctx.source("linux_auth")
    r = client.post("/api/v1/auth/register", json={"organization_name": "Other", "organization_slug": ctx.slug + "-b",
                                                   "email": f"root@b{ctx.slug}.example.com", "full_name": "B",
                                                   "password": PASSWORD})
    assert r.status_code == 201
    tok = client.post("/api/v1/auth/login", json={"organization": ctx.slug + "-b",
                                                  "email": f"root@b{ctx.slug}.example.com",
                                                  "password": PASSWORD}).json()["access_token"]
    hb = {"Authorization": f"Bearer {tok}"}
    assert client.patch(f"/api/v1/admin/sources/{sid}", headers=hb, json={"name": "pwned"}).status_code == 404
    assert all(s["id"] != sid for s in client.get("/api/v1/admin/sources", headers=hb).json())


def test_security_headers_present(ctx):
    r = ctx.c.get("/api/v1/auth/me", headers=ctx.h())
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"]
