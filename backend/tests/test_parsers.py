"""Phase 4: every supported source normalizes into the unified event format."""
import json
from datetime import datetime, timezone

import pytest

from app.core.security import mask_sensitive
from app.services.parsers import ParseError, parse, parse_time
from tests.conftest import sshd, ts

NOW = datetime.now(timezone.utc)


def test_linux_auth_failed_and_accepted():
    f = parse("linux_auth", sshd(ts(1), False, "admin", "203.0.113.9"))
    assert (f["category"], f["action"], f["username"], f["src_ip"]) == \
           ("authentication", "login_failed", "admin", "203.0.113.9")
    a = parse("linux_auth", sshd(ts(1), True, "alice", "10.0.0.4"))
    assert a["action"] == "login_success" and a["fields"]["src_port"] == 50000
    inv = parse("linux_auth", f"{ts(1):%b %d %H:%M:%S} h sshd[1]: Failed password for invalid user oracle from "
                                f"198.51.100.2 port 41 ssh2")
    assert inv["username"] == "oracle" and inv["fields"]["invalid_user"] is True


def test_sudo_and_rfc5424():
    s = parse("linux_auth", f"{ts(1):%b %d %H:%M:%S} host sudo:   bob : 3 incorrect password attempts ; TTY=pts/0 ; "
                            f"PWD=/home/bob ; USER=root ; COMMAND=/bin/cat /etc/shadow")
    assert s["action"] == "sudo_failed" and s["username"] == "bob"
    r = parse("linux_syslog", f"<34>1 {ts(1).isoformat()} host01 kernel - - - Out of memory: Killed process 42")
    assert r["severity"] == "high" and r["hostname"] == "host01"


def test_windows_security_events():
    ev = parse("windows_security", {"EventID": 4625, "TimeCreated": ts(2).isoformat(), "Computer": "WS-12",
                                    "EventData": {"TargetUserName": "jdoe", "IpAddress": "10.1.1.7", "LogonType": 10}})
    assert ev["action"] == "login_failed" and ev["protocol"] == "rdp" and ev["src_ip"] == "10.1.1.7"
    cleared = parse("windows_security", json.dumps({"EventID": 1102, "TimeCreated": ts(1).isoformat(),
                                                    "Computer": "DC1"}))
    assert cleared["action"] == "audit_log_cleared" and cleared["severity"] == "high"


def test_web_access_combined_log():
    t = ts(1).strftime("%d/%b/%Y:%H:%M:%S +0000")
    ev = parse("web_access", f'198.51.100.7 - - [{t}] "GET /../../etc/passwd HTTP/1.1" 404 12 "-" "curl/8"')
    assert ev["action"] == "http_not_found" and ev["fields"]["suspicious_path"] and ev["severity"] == "medium"


def test_zeek_suricata_netflow_firewall_application():
    z = parse("zeek", {"ts": ts(1).timestamp(), "uid": "C1", "id.orig_h": "10.0.0.5", "id.orig_p": 5555,
                       "id.resp_h": "10.0.0.9", "id.resp_p": 22, "proto": "tcp", "conn_state": "REJ"})
    assert z["action"] == "connection_failed" and z["network"]["dst_port"] == 22
    s = parse("suricata", {"timestamp": ts(1).isoformat(), "event_type": "alert", "src_ip": "10.0.0.5",
                           "src_port": 1, "dest_ip": "10.0.0.9", "dest_port": 80, "proto": "TCP",
                           "alert": {"signature": "ET SCAN Nmap", "severity": 1, "signature_id": 2000}})
    assert s["category"] == "ids" and s["severity"] == "high"
    n = parse("netflow", {"first_switched": ts(1).isoformat(), "src_addr": "10.0.0.5", "dst_addr": "8.8.8.8",
                          "protocol": 17, "dst_port": 53, "in_bytes": 80})
    assert n["protocol"] == "udp" and n["network"]["bytes_out"] == 80
    fw = parse("firewall", f"{ts(1):%b %d %H:%M:%S} gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.5 "
                           f"DST=10.0.0.1 PROTO=TCP SPT=4444 DPT=3389")
    assert fw["action"] == "firewall_drop" and fw["network"]["dst_port"] == 3389
    app = parse("application", {"timestamp": ts(1).isoformat(), "level": "error", "message": "payment failed",
                                "user": "u1", "service": "billing"})
    assert app["severity"] == "medium" and app["hostname"] == "billing"


@pytest.mark.parametrize("src,raw", [
    ("linux_auth", "not a syslog line"), ("windows_security", "{bad json"), ("windows_security", {"x": 1}),
    ("web_access", "GET / HTTP/1.1"), ("zeek", {"uid": "no ts"}), ("netflow", {"timestamp": 1, "src_addr": "x"}),
    ("application", {"timestamp": "2026-01-01T00:00:00Z"}),
])
def test_invalid_records_raise_parse_error(src, raw):
    with pytest.raises(ParseError):
        parse(src, raw)


def test_timestamp_normalization():
    assert parse_time(1767225600).tzinfo is not None
    assert parse_time("2026-01-01T05:30:00+05:30") == parse_time("2026-01-01T00:00:00Z")
    assert parse_time(1767225600000) == parse_time(1767225600)
    with pytest.raises(ParseError):
        parse_time((NOW.replace(year=NOW.year + 1)).isoformat())


def test_masking():
    s = mask_sensitive("login user=bob password=hunter2 Authorization: Bearer abc.def card 4111 1111 1111 1111")
    assert "hunter2" not in s and "abc.def" not in s and "4111" not in s
