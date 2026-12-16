"""Demo traffic simulator: python -m app.demo --url http://localhost:8000 [--org demo]

Creates (or reuses) a demo organization and sources, then sends realistic *synthetic* logs
through the public ingestion API, so the whole pipeline (parse → store → detect → alert) runs
exactly as for real data. Every event is labelled origin="synthetic" and the UI shows that.
All IPs are private or documentation ranges (RFC 1918 / RFC 5737). Nothing is sent anywhere
except to your own SENTINELX API.
"""
import argparse
import json
import random
import sys
from datetime import datetime, timedelta, timezone

import httpx

PASSWORD = "Demo!Passw0rd#2026"
USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
HOSTS = ["web01", "web02", "db01", "bastion"]
now = datetime.now(timezone.utc)


def syslog(t, host, prog, msg):
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S} {host} {prog}: {msg}"


def sshd(t, ok, user, ip, port, host="bastion"):
    verb = "Accepted password" if ok else "Failed password"
    return syslog(t, host, "sshd[2211]", f"{verb} for {user} from {ip} port {port} ssh2")


class Demo:
    def __init__(self, url: str, org: str):
        self.c = httpx.Client(base_url=url.rstrip("/"), timeout=120)
        self.org = org
        self.h: dict = {}
        self.keys: dict[str, str] = {}

    def login(self):
        email = f"admin@{self.org}.example.com"
        r = self.c.post("/api/v1/auth/login", json={"organization": self.org, "email": email, "password": PASSWORD})
        if r.status_code == 401:
            r = self.c.post("/api/v1/auth/register", json={
                "organization_name": "Demo SOC", "organization_slug": self.org, "email": email,
                "full_name": "Demo Admin", "password": PASSWORD})
            r.raise_for_status()
            r = self.c.post("/api/v1/auth/login", json={"organization": self.org, "email": email, "password": PASSWORD})
            for role, name in [("soc_analyst", "Sam Analyst"), ("security_investigator", "Ivy Investigator"),
                               ("security_admin", "Ada Admin"), ("read_only_auditor", "Otto Auditor")]:
                self.c.post("/api/v1/admin/users", headers={"Authorization": f"Bearer {r.json()['access_token']}"},
                            json={"email": f"{role}@{self.org}.example.com", "full_name": name, "role": role,
                                  "password": PASSWORD})
        r.raise_for_status()
        self.h = {"Authorization": f"Bearer {r.json()['access_token']}"}

    def source(self, name, stype, host=None):
        existing = {s["name"]: s for s in self.c.get("/api/v1/admin/sources", headers=self.h).json()}
        if name in existing:
            r = self.c.post(f"/api/v1/admin/sources/{existing[name]['id']}/rotate-key", headers=self.h)
        else:
            r = self.c.post("/api/v1/admin/sources", headers=self.h, json={
                "name": name, "source_type": stype, "hostname": host, "expected_interval_seconds": 600})
        r.raise_for_status()
        self.keys[name] = r.json()["ingest_key"]

    def send(self, name, events):
        for i in range(0, len(events), 2000):
            r = self.c.post("/api/v1/ingest/events", headers={"X-Source-Key": self.keys[name]},
                            json={"events": events[i:i + 2000], "origin": "synthetic"})
            r.raise_for_status()
            j = r.json()
            print(f"  {name:<16} accepted {j['accepted']:>5}  rejected {len(j['rejected'])}")


def build(seed: int = 1):
    rnd = random.Random(seed)
    auth, win, web, zeek, suri, app = [], [], [], [], [], []
    # 24h of normal logins in business hours (baselines), each user from 1-2 usual IPs.
    usual = {u: [f"10.10.{i}.{rnd.randint(10, 200)}" for i in range(rnd.randint(1, 2))] for u in USERS}
    for h in range(24 * 3, 0, -1):
        t0 = now - timedelta(hours=h)
        if 8 <= t0.hour <= 18:
            for u in USERS:
                if rnd.random() < 0.55:
                    t = t0 + timedelta(minutes=rnd.randint(0, 59), seconds=rnd.randint(0, 59))
                    auth.append(sshd(t, True, u, rnd.choice(usual[u]), rnd.randint(30000, 60000)))
                    if rnd.random() < 0.05:
                        auth.append(sshd(t - timedelta(seconds=5), False, u, rnd.choice(usual[u]), rnd.randint(30000, 60000)))
    # Brute force from one source, password spray from another, then compromise of svc_backup.
    t = now - timedelta(minutes=95)
    for i in range(40):
        auth.append(sshd(t + timedelta(seconds=i * 3), False, rnd.choice(["root", "admin", "oracle"]), "203.0.113.45", 40000 + i))
    t = now - timedelta(minutes=70)
    for i, u in enumerate(["alice", "bob", "carol", "dave", "erin", "frank", "test", "guest"]):
        auth.append(sshd(t + timedelta(seconds=i * 20), False, u, "198.51.100.77", 41000 + i))
    t = now - timedelta(minutes=40)
    for i in range(7):
        auth.append(sshd(t + timedelta(seconds=i * 15), False, "svc_backup", "198.51.100.23", 42000 + i))
    auth.append(sshd(t + timedelta(minutes=3), True, "svc_backup", "198.51.100.23", 42999))
    auth.append(syslog(t + timedelta(minutes=4), "bastion", "sudo",
                       "  svc_backup : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash"))
    auth.append(syslog(t + timedelta(minutes=5), "bastion", "sudo",
                       "  svc_backup : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/id"))
    auth.append(syslog(t + timedelta(minutes=6), "bastion", "sudo",
                       "  svc_backup : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh"))
    # Off-hours login from a new IP (UEBA).
    auth.append(sshd(now.replace(hour=3, minute=12, second=0) if now.hour > 3 else now - timedelta(minutes=20),
                     True, "carol", "192.0.2.199", 43000))
    # Windows: failed logons, lockout, group change, cleared log.
    t = now - timedelta(minutes=55)
    for i in range(12):
        win.append({"EventID": 4625, "TimeCreated": (t + timedelta(seconds=i * 4)).isoformat(), "Computer": "WS-FIN-07",
                    "EventData": {"TargetUserName": "jdoe", "IpAddress": "10.20.0.66", "LogonType": 10}})
    win.append({"EventID": 4740, "TimeCreated": (t + timedelta(minutes=1)).isoformat(), "Computer": "DC01",
                "EventData": {"TargetUserName": "jdoe"}})
    win.append({"EventID": 4732, "TimeCreated": (t + timedelta(minutes=8)).isoformat(), "Computer": "DC01",
                "EventData": {"TargetUserName": "Administrators", "SubjectUserName": "helpdesk2"}})
    win.append({"EventID": 1102, "TimeCreated": (t + timedelta(minutes=9)).isoformat(), "Computer": "WS-FIN-07"})
    for h in range(24 * 3, 0, -1):   # normal Windows logons: own workstation, business hours
        t0 = now - timedelta(hours=h)
        if 8 <= t0.hour <= 18:
            for u in USERS:
                if rnd.random() < 0.4:
                    win.append({"EventID": 4624, "TimeCreated": (t0 + timedelta(minutes=rnd.randint(0, 59))).isoformat(),
                                "Computer": f"WS-{u.upper()}", "EventData": {"TargetUserName": u, "IpAddress": usual[u][0],
                                                                            "LogonType": 3, "WorkstationName": f"WS-{u.upper()}"}})
    # Web: normal browsing + a content-discovery scanner with traversal attempts.
    paths = ["/", "/login", "/static/app.js", "/api/v1/items", "/dashboard", "/favicon.ico"]
    for i in range(600):
        tt = now - timedelta(minutes=rnd.randint(1, 1400))
        web.append(f'10.30.{rnd.randint(0, 3)}.{rnd.randint(2, 250)} - - [{tt:%d/%b/%Y:%H:%M:%S} +0000] '
                   f'"GET {rnd.choice(paths)} HTTP/1.1" {rnd.choice([200, 200, 200, 304, 404])} {rnd.randint(200, 9000)} "-" "Mozilla/5.0"')
    tt = now - timedelta(minutes=30)
    for i, p in enumerate(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/../../etc/passwd",
                           "/admin", "/backup.zip", "/config.php"] * 8):
        web.append(f'203.0.113.88 - - [{tt + timedelta(seconds=i):%d/%b/%Y:%H:%M:%S} +0000] '
                   f'"GET {p} HTTP/1.1" 404 120 "-" "gobuster/3.6"')
    # Network: background flows + a port scan + a DoS-like flood + traffic to a watchlisted IP.
    from app.ml.synthetic import to_zeek_conn, generate
    flows = generate(n_clients=15, n_monitors=1, n_backup=1, attackers_per_type=1, duration_s=3600, seed=seed,
                     start=(now - timedelta(minutes=75)).timestamp())
    flows = flows[flows["ts"] < now.timestamp() - 5]
    zeek = [json.loads(x) for x in to_zeek_conn(flows)]
    tt = (now - timedelta(minutes=12)).timestamp()
    zeek += [{"ts": tt + i * 0.5, "uid": f"CI{i}", "id.orig_h": "10.1.0.33", "id.orig_p": 51000 + i,
              "id.resp_h": "203.0.113.200", "id.resp_p": 443, "proto": "tcp", "conn_state": "SF",
              "orig_bytes": 90000, "resp_bytes": 1200, "duration": 3.2} for i in range(3)]
    # Suricata.
    for i in range(6):
        suri.append({"timestamp": (now - timedelta(minutes=25 - i)).isoformat(), "event_type": "alert",
                     "src_ip": "203.0.113.45", "src_port": 40100 + i, "dest_ip": "10.2.0.7", "dest_port": 22, "proto": "TCP",
                     "alert": {"signature": "ET SCAN Potential SSH Scan", "signature_id": 2001219, "severity": 2,
                               "category": "Attempted Information Leak"}})
    suri.append({"timestamp": (now - timedelta(minutes=18)).isoformat(), "event_type": "alert", "src_ip": "10.1.0.33",
                 "src_port": 51010, "dest_ip": "203.0.113.200", "dest_port": 443, "proto": "TCP",
                 "alert": {"signature": "ET MALWARE Possible C2 Beacon (demo signature)", "signature_id": 9000001,
                           "severity": 1, "category": "A Network Trojan was detected"}})
    # Application logs.
    for i in range(80):
        app.append({"timestamp": (now - timedelta(minutes=rnd.randint(1, 900))).isoformat(), "level": rnd.choice(["info"] * 8 + ["warning", "error"]),
                    "message": rnd.choice(["order created", "payment authorized", "session refreshed", "cache miss"]),
                    "service": "storefront", "user": rnd.choice(USERS)})
    return auth, win, web, zeek, suri, app


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--org", default="demo")
    a = ap.parse_args(argv)
    d = Demo(a.url, a.org)
    d.login()
    print(f"Demo org '{a.org}'  admin: admin@{a.org}.example.com / {PASSWORD}")
    for name, stype, host in [("bastion-sshd", "linux_auth", "bastion"), ("windows-dc", "windows_security", "DC01"),
                              ("web-nginx", "web_access", "web01"), ("zeek-core", "zeek", None),
                              ("suricata-edge", "suricata", None), ("storefront-app", "application", "storefront")]:
        d.source(name, stype, host)
    srcs = {s["name"]: s["id"] for s in d.c.get("/api/v1/intel/sources", headers=d.h).json()}
    d.c.post("/api/v1/intel/indicators", headers=d.h, json={
        "source_id": srcs["Internal watchlist"], "value": "203.0.113.200", "reputation": "malicious", "confidence": 85,
        "tags": ["demo", "c2"]})
    d.c.post("/api/v1/intel/indicators", headers=d.h, json={
        "source_id": srcs["Internal watchlist"], "value": "203.0.113.45", "reputation": "suspicious", "confidence": 60,
        "tags": ["demo", "ssh-scanner"]})
    auth, win, web, zeek, suri, app = build()
    print("Sending synthetic telemetry…")
    d.send("bastion-sshd", sorted(auth, key=lambda x: x[:15]))
    d.send("windows-dc", win)
    d.send("web-nginx", web)
    d.send("zeek-core", zeek)
    d.send("suricata-edge", suri)
    d.send("storefront-app", app)
    alerts = d.c.get("/api/v1/alerts", headers=d.h, params={"limit": 200}).json()
    print(f"Done. {alerts['total']} alerts now open in the demo org.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
