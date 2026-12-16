"""Source parsers -> unified normalized event (Phase 4).

Each parser takes one raw record (str line or dict) and returns a dict with the normalized
fields. Pure functions: no I/O, deterministic, so they can run both at the API edge
(validation) and in the Event Processing worker.
"""
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from app.models.base import EventCategory, Severity, SourceType


class ParseError(ValueError):
    """Raised for records that can't be normalized. Non-retryable: goes straight to the DLQ."""


SEV_ORDER = ["informational", "low", "medium", "high", "critical"]


def sev_at_least(a: str, b: str) -> bool:
    return SEV_ORDER.index(a) >= SEV_ORDER.index(b)


# ---------------------------------------------------------------- field helpers
def clean_ip(v: Any) -> str | None:
    if v in (None, "", "-", "::", "0.0.0.0"):
        return None
    try:
        return str(ipaddress.ip_address(str(v).strip().strip("[]")))
    except ValueError:
        return None


def to_int(v: Any) -> int | None:
    try:
        return int(float(v)) if v not in (None, "", "-") else None
    except (TypeError, ValueError):
        return None


def to_float(v: Any) -> float | None:
    try:
        return float(v) if v not in (None, "", "-") else None
    except (TypeError, ValueError):
        return None


def parse_time(v: Any, now: datetime | None = None) -> datetime:
    """Accepts epoch seconds/ms, ISO-8601 (with Z or offset), Windows/.NET style, syslog style."""
    now = now or datetime.now(timezone.utc)
    if v is None or v == "":
        raise ParseError("missing timestamp")
    if isinstance(v, (int, float)) or (isinstance(v, str) and re.fullmatch(r"\d{9,13}(\.\d+)?", v)):
        x = float(v)
        if x > 1e11:  # milliseconds
            x /= 1000
        dt = datetime.fromtimestamp(x, tz=timezone.utc)
    else:
        s = str(v).strip().replace("Z", "+00:00")
        s = re.sub(r"(\.\d{6})\d+", r"\1", s)                       # trim >6 fractional digits
        s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)             # +0000 -> +00:00
        try:
            dt = datetime.fromisoformat(s)
        except ValueError:
            try:
                dt = datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z")   # Apache/Nginx
            except ValueError:
                raise ParseError(f"unrecognized timestamp: {v!r}")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
    if dt > now + timedelta(minutes=10):
        raise ParseError("timestamp is in the future")
    if dt < now - timedelta(days=3650):
        raise ParseError("timestamp is older than 10 years")
    return dt


_SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
                        r"(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")
_RFC5424 = re.compile(r"^<\d+>\d\s(?P<ts>\S+)\s(?P<host>\S+)\s(?P<prog>\S+)\s(?P<pid>\S+)\s\S+\s(?:-|\[.*?\])\s?(?P<msg>.*)$")
_ISO_SYSLOG = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s+(?P<host>\S+)\s+(?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$")


def split_syslog(line: str, now: datetime | None = None) -> tuple[datetime, str, str, str]:
    now = now or datetime.now(timezone.utc)
    line = re.sub(r"^<\d+>(?=[A-Z])", "", line.strip())
    if m := _SYSLOG_TS.match(line):
        dt = datetime.strptime(f"{now.year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
        dt = dt.replace(tzinfo=timezone.utc)
        if dt > now + timedelta(days=1):  # RFC3164 has no year: Dec logs read in January
            dt = dt.replace(year=now.year - 1)
        return dt, m["host"], m["prog"], m["msg"]
    if m := _RFC5424.match(line) or _ISO_SYSLOG.match(line):
        return parse_time(m["ts"], now), m["host"], m["prog"], m["msg"]
    raise ParseError("not a syslog line")


def _ev(**kw) -> dict:
    base = {"category": EventCategory.SYSTEM.value, "action": "log", "severity": Severity.INFORMATIONAL.value,
            "src_ip": None, "dst_ip": None, "protocol": None, "username": None, "hostname": None,
            "fields": {}, "network": None}
    base.update(kw)
    return base


# ---------------------------------------------------------------- Linux auth (sshd, sudo, PAM)
_SSH_FAIL = re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_OK = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+)")
_PAM_FAIL = re.compile(r"authentication failure;.*?rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")
_SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:(?P<err>.*?) ; )?TTY=\S+ ; PWD=\S+ ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.+)$")
_SESSION = re.compile(r"session (?P<state>opened|closed) for user (?P<user>\S+)")


def parse_linux_auth(raw: Any, now=None) -> dict:
    if not isinstance(raw, str):
        raise ParseError("linux_auth expects a text line")
    ts, host, prog, msg = split_syslog(raw, now)
    common = dict(event_time=ts, hostname=host, category=EventCategory.AUTHENTICATION.value, protocol="ssh"
                  if prog.startswith("sshd") else None, fields={"program": prog})

    def _mk(**kw):  # later keys win, so a case can override category/fields
        return _ev(**{**common, **kw})
    if m := _SSH_FAIL.search(msg):
        return _mk(action="login_failed", severity="low", username=m["user"] or None,
                   src_ip=clean_ip(m["ip"]), description=f"SSH {m['method']} login failed for {m['user']}",
                   fields={"program": prog, "method": m["method"], "src_port": int(m["port"]),
                           "invalid_user": "invalid user" in msg})
    if m := _SSH_OK.search(msg):
        return _mk(action="login_success", severity="informational", username=m["user"],
                   src_ip=clean_ip(m["ip"]), description=f"SSH {m['method']} login accepted for {m['user']}",
                   fields={"program": prog, "method": m["method"], "src_port": int(m["port"])})
    if m := _SSH_INVALID.search(msg):
        return _mk(action="invalid_user", severity="low", username=m["user"] or None,
                   src_ip=clean_ip(m["ip"]), description=f"SSH attempt for non-existent user {m['user']}")
    if m := _PAM_FAIL.search(msg):
        return _mk(action="login_failed", severity="low", username=m["user"],
                   src_ip=clean_ip(m["ip"]), description="PAM authentication failure")
    if prog == "sudo" and (m := _SUDO.match(msg)):
        failed = bool(m["err"])
        return _mk(category=EventCategory.PROCESS.value, action="sudo_failed" if failed else "sudo",
                   severity="medium" if failed else "informational", username=m["user"],
                   description=f"sudo {'denied' if failed else 'run'} as {m['target']}: {m['cmd'][:200]}",
                   fields={"program": prog, "target_user": m["target"], "command": m["cmd"][:500],
                           "error": m["err"]})
    if m := _SESSION.search(msg):
        return _mk(action=f"session_{m['state']}", username=m["user"],
                   description=f"Session {m['state']} for {m['user']}")
    return _mk(category=EventCategory.SYSTEM.value, action="auth_log",
               description=msg[:500])


def parse_linux_syslog(raw: Any, now=None) -> dict:
    if not isinstance(raw, str):
        raise ParseError("linux_syslog expects a text line")
    ts, host, prog, msg = split_syslog(raw, now)
    if prog.startswith(("sshd", "sudo")) or "pam_unix" in msg:
        return parse_linux_auth(raw, now)
    low = msg.lower()
    sev = "medium" if any(k in low for k in ("error", "fail", "denied", "segfault")) else "informational"
    if "out of memory" in low or "kernel panic" in low:
        sev = "high"
    return _ev(event_time=ts, hostname=host, action="syslog", severity=sev, description=msg[:500],
               fields={"program": prog})


# ---------------------------------------------------------------- Windows Security (JSON / Winlogbeat-ish)
_WIN_EVENTS: dict[int, tuple[str, str, str, str]] = {
    4624: ("authentication", "login_success", "informational", "An account was successfully logged on"),
    4625: ("authentication", "login_failed", "low", "An account failed to log on"),
    4634: ("authentication", "logoff", "informational", "An account was logged off"),
    4648: ("authentication", "explicit_credentials", "low", "Logon attempted with explicit credentials"),
    4672: ("authentication", "special_privileges", "low", "Special privileges assigned to new logon"),
    4688: ("process", "process_created", "informational", "A new process has been created"),
    4697: ("system", "service_installed", "medium", "A service was installed"),
    4720: ("authentication", "user_created", "medium", "A user account was created"),
    4722: ("authentication", "user_enabled", "low", "A user account was enabled"),
    4724: ("authentication", "password_reset", "medium", "An attempt was made to reset a password"),
    4728: ("authentication", "group_member_added", "medium", "Member added to a security-enabled global group"),
    4732: ("authentication", "group_member_added", "medium", "Member added to a security-enabled local group"),
    4740: ("authentication", "account_locked", "medium", "A user account was locked out"),
    4768: ("authentication", "kerberos_tgt", "informational", "A Kerberos TGT was requested"),
    4771: ("authentication", "kerberos_preauth_failed", "low", "Kerberos pre-authentication failed"),
    4776: ("authentication", "ntlm_validation", "informational", "Credential validation attempted"),
    1102: ("system", "audit_log_cleared", "high", "The audit log was cleared"),
}


def parse_windows_security(raw: Any, now=None) -> dict:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raise ParseError("windows_security expects JSON")
    if not isinstance(raw, dict):
        raise ParseError("windows_security expects an object")
    d = {**raw.get("EventData", {}), **{k: v for k, v in raw.items() if k != "EventData"}}
    eid = to_int(d.get("EventID") or d.get("event_id") or (d.get("winlog") or {}).get("event_id"))
    if eid is None:
        raise ParseError("missing EventID")
    ts = parse_time(d.get("TimeCreated") or d.get("@timestamp") or d.get("timestamp"), now)
    cat, action, sev, desc = _WIN_EVENTS.get(eid, ("system", f"win_{eid}", "informational", f"Windows event {eid}"))
    user = d.get("TargetUserName") or d.get("SubjectUserName")
    if user in ("-", ""):
        user = None
    logon_type = to_int(d.get("LogonType"))
    fields = {"event_id": eid, "logon_type": logon_type, "domain": d.get("TargetDomainName"),
              "status": d.get("Status"), "sub_status": d.get("SubStatus"),
              "process": d.get("NewProcessName") or d.get("ProcessName"),
              "command_line": (d.get("CommandLine") or "")[:500] or None,
              "workstation": d.get("WorkstationName")}
    return _ev(event_time=ts, category=cat, action=action, severity=sev, username=user,
               hostname=d.get("Computer") or d.get("host"), src_ip=clean_ip(d.get("IpAddress")),
               protocol="rdp" if logon_type == 10 else ("smb" if logon_type == 3 else None),
               description=f"{desc}" + (f" ({user})" if user else ""),
               fields={k: v for k, v in fields.items() if v is not None})


# ---------------------------------------------------------------- Web access (Apache/Nginx combined)
_COMBINED = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)'
                       r' (?P<proto>[^"]+)" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
_SUSPICIOUS_PATH = re.compile(r"(?i)(\.\./|/etc/passwd|<script|union\s+select|/wp-login|/\.env|/\.git|cmd=|/phpmyadmin)")


def parse_web_access(raw: Any, now=None) -> dict:
    if not isinstance(raw, str) or not (m := _COMBINED.match(raw.strip())):
        raise ParseError("not a combined/common log format line")
    status = int(m["status"])
    suspicious = bool(_SUSPICIOUS_PATH.search(m["path"]))
    sev = "medium" if suspicious else ("low" if status in (401, 403) else "informational")
    action = "http_request"
    if status in (401, 403):
        action = "http_auth_denied"
    elif status == 404:
        action = "http_not_found"
    elif status >= 500:
        action = "http_server_error"
    return _ev(event_time=parse_time(m["ts"], now), category=EventCategory.WEB.value, action=action, severity=sev,
               src_ip=clean_ip(m["ip"]), protocol="http", username=None if m["user"] == "-" else m["user"],
               description=f"{m['method']} {m['path'][:200]} -> {status}",
               fields={"method": m["method"], "path": m["path"][:1000], "status": status, "bytes": to_int(m["size"]),
                       "user_agent": (m["ua"] or "")[:300], "referrer": (m["ref"] or "")[:300],
                       "suspicious_path": suspicious})


# ---------------------------------------------------------------- Application logs (JSON)
_LEVEL_SEV = {"debug": "informational", "info": "informational", "warn": "low", "warning": "low",
              "error": "medium", "critical": "high", "fatal": "high"}


def parse_application(raw: Any, now=None) -> dict:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raise ParseError("application logs must be JSON objects")
    if not isinstance(raw, dict):
        raise ParseError("application log must be an object")
    msg = str(raw.get("message") or raw.get("msg") or "")
    if not msg:
        raise ParseError("missing message")
    level = str(raw.get("level") or raw.get("severity") or "info").lower()
    action = str(raw.get("action") or raw.get("event") or "app_log")[:64]
    cat = EventCategory.AUTHENTICATION.value if action.startswith(("login", "auth", "mfa", "password")) \
        else EventCategory.APPLICATION.value
    extra = {k: v for k, v in raw.items() if k not in ("message", "msg", "timestamp", "time", "@timestamp")}
    return _ev(event_time=parse_time(raw.get("timestamp") or raw.get("time") or raw.get("@timestamp"), now),
               category=cat, action=action, severity=_LEVEL_SEV.get(level, "informational"),
               username=raw.get("user") or raw.get("username"), src_ip=clean_ip(raw.get("ip") or raw.get("src_ip")),
               hostname=raw.get("host") or raw.get("service"), description=msg[:500],
               fields=json.loads(json.dumps(extra, default=str)))


# ---------------------------------------------------------------- Firewall (iptables / generic JSON)
_KV = re.compile(r"\b([A-Z]+)=(\S*)")


def parse_firewall(raw: Any, now=None) -> dict:
    if isinstance(raw, dict) or (isinstance(raw, str) and raw.lstrip().startswith("{")):
        d = raw if isinstance(raw, dict) else json.loads(raw)
        ts = parse_time(d.get("timestamp") or d.get("time"), now)
        action = str(d.get("action", "unknown")).lower()
        kv = {"SRC": d.get("src_ip"), "DST": d.get("dst_ip"), "SPT": d.get("src_port"), "DPT": d.get("dst_port"),
              "PROTO": d.get("protocol")}
        host = d.get("host")
    elif isinstance(raw, str):
        ts, host, _prog, msg = split_syslog(raw, now)
        kv = dict(_KV.findall(msg))
        low = msg.lower()
        action = "drop" if any(x in low for x in ("drop", "block", "reject", "deny")) else "allow"
    else:
        raise ParseError("firewall expects a line or JSON object")
    action = {"accept": "allow", "permit": "allow", "deny": "drop", "block": "drop", "reject": "drop"}.get(action, action)
    proto = (kv.get("PROTO") or "").lower() or None
    net = {"src_port": to_int(kv.get("SPT")), "dst_port": to_int(kv.get("DPT")), "transport": proto,
           "conn_state": "REJ" if action == "drop" else None}
    return _ev(event_time=ts, category=EventCategory.NETWORK.value, action=f"firewall_{action}",
               severity="low" if action == "drop" else "informational", src_ip=clean_ip(kv.get("SRC")),
               dst_ip=clean_ip(kv.get("DST")), protocol=proto, hostname=host,
               description=f"Firewall {action} {proto or ''} {kv.get('SRC')}:{kv.get('SPT')} -> "
                           f"{kv.get('DST')}:{kv.get('DPT')}", network=net)


# ---------------------------------------------------------------- Zeek (JSON conn.log / dns.log)
def _json(raw: Any, what: str) -> dict:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            raise ParseError(f"{what} expects JSON (enable LogAscii::use_json)")
    if not isinstance(raw, dict):
        raise ParseError(f"{what} expects an object")
    return raw


def parse_zeek(raw: Any, now=None) -> dict:
    d = _json(raw, "zeek")
    ts = parse_time(d.get("ts"), now)
    src, dst = clean_ip(d.get("id.orig_h")), clean_ip(d.get("id.resp_h"))
    if "query" in d:  # dns.log
        return _ev(event_time=ts, category=EventCategory.NETWORK.value, action="dns_query", src_ip=src, dst_ip=dst,
                   protocol="dns", description=f"DNS {d.get('qtype_name', '')} {d.get('query')}",
                   fields={"query": d.get("query"), "rcode": d.get("rcode_name"), "uid": d.get("uid")},
                   network={"src_port": to_int(d.get("id.orig_p")), "dst_port": to_int(d.get("id.resp_p")),
                            "transport": d.get("proto"), "app_protocol": "dns"})
    state = d.get("conn_state")
    failed = state in ("S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH")
    net = {"src_port": to_int(d.get("id.orig_p")), "dst_port": to_int(d.get("id.resp_p")),
           "transport": d.get("proto"), "app_protocol": d.get("service"), "duration_seconds": to_float(d.get("duration")),
           "bytes_out": to_int(d.get("orig_bytes")), "bytes_in": to_int(d.get("resp_bytes")),
           "packets_out": to_int(d.get("orig_pkts")), "packets_in": to_int(d.get("resp_pkts")), "conn_state": state}
    return _ev(event_time=ts, category=EventCategory.NETWORK.value,
               action="connection_failed" if failed else "connection", severity="informational",
               src_ip=src, dst_ip=dst, protocol=d.get("service") or d.get("proto"),
               description=f"{d.get('proto', '?')} {src}:{net['src_port']} -> {dst}:{net['dst_port']} ({state})",
               fields={"uid": d.get("uid"), "history": d.get("history")}, network=net)


# ---------------------------------------------------------------- Suricata eve.json
_SURI_SEV = {1: "high", 2: "medium", 3: "low", 4: "informational"}


def parse_suricata(raw: Any, now=None) -> dict:
    d = _json(raw, "suricata")
    et = d.get("event_type")
    ts = parse_time(d.get("timestamp"), now)
    src, dst = clean_ip(d.get("src_ip")), clean_ip(d.get("dest_ip"))
    net = {"src_port": to_int(d.get("src_port")), "dst_port": to_int(d.get("dest_port")),
           "transport": (d.get("proto") or "").lower() or None, "app_protocol": d.get("app_proto")}
    if et == "alert":
        a = d.get("alert") or {}
        sev = _SURI_SEV.get(to_int(a.get("severity")) or 3, "low")
        return _ev(event_time=ts, category=EventCategory.IDS.value, action="ids_alert", severity=sev,
                   src_ip=src, dst_ip=dst, protocol=net["transport"],
                   description=f"Suricata: {a.get('signature', 'alert')}",
                   fields={"signature": a.get("signature"), "signature_id": a.get("signature_id"),
                           "ids_category": a.get("category"), "ids_action": a.get("action"),
                           "ids_severity": a.get("severity")}, network=net)
    if et == "flow":
        f = d.get("flow") or {}
        net.update(bytes_out=to_int(f.get("bytes_toserver")), bytes_in=to_int(f.get("bytes_toclient")),
                   packets_out=to_int(f.get("pkts_toserver")), packets_in=to_int(f.get("pkts_toclient")),
                   conn_state=f.get("state"))
        return _ev(event_time=ts, category=EventCategory.NETWORK.value, action="connection", src_ip=src, dst_ip=dst,
                   protocol=net["transport"], description=f"Flow {src} -> {dst}:{net['dst_port']}", network=net)
    return _ev(event_time=ts, category=EventCategory.IDS.value, action=f"suricata_{et or 'event'}", src_ip=src,
               dst_ip=dst, description=f"Suricata {et} event", network=net)


# ---------------------------------------------------------------- NetFlow / IPFIX (JSON from a collector)
_PROTO_NUM = {1: "icmp", 6: "tcp", 17: "udp"}


def parse_netflow(raw: Any, now=None) -> dict:
    d = _json(raw, "netflow")
    proto = d.get("protocol")
    proto = _PROTO_NUM.get(to_int(proto), str(proto).lower() if proto else None)
    src, dst = clean_ip(d.get("src_addr") or d.get("src_ip")), clean_ip(d.get("dst_addr") or d.get("dst_ip"))
    if not src or not dst:
        raise ParseError("netflow record needs src and dst addresses")
    start = d.get("first_switched") or d.get("start") or d.get("timestamp")
    end = d.get("last_switched") or d.get("end")
    ts = parse_time(start, now)
    dur = (parse_time(end, now) - ts).total_seconds() if end else to_float(d.get("duration"))
    net = {"src_port": to_int(d.get("src_port")), "dst_port": to_int(d.get("dst_port")), "transport": proto,
           "duration_seconds": dur, "bytes_out": to_int(d.get("in_bytes") or d.get("bytes")),
           "bytes_in": to_int(d.get("out_bytes")), "packets_out": to_int(d.get("in_pkts") or d.get("packets")),
           "packets_in": to_int(d.get("out_pkts")), "conn_state": d.get("conn_state")}
    return _ev(event_time=ts, category=EventCategory.NETWORK.value, action="connection", src_ip=src, dst_ip=dst,
               protocol=proto, description=f"Flow {proto} {src} -> {dst}:{net['dst_port']}", network=net)


PARSERS: dict[str, Callable[..., dict]] = {
    SourceType.LINUX_AUTH.value: parse_linux_auth,
    SourceType.LINUX_SYSLOG.value: parse_linux_syslog,
    SourceType.WINDOWS_SECURITY.value: parse_windows_security,
    SourceType.WEB_ACCESS.value: parse_web_access,
    SourceType.APPLICATION.value: parse_application,
    SourceType.FIREWALL.value: parse_firewall,
    SourceType.ZEEK.value: parse_zeek,
    SourceType.SURICATA.value: parse_suricata,
    SourceType.NETFLOW.value: parse_netflow,
}


def parse(source_type: str, raw: Any, now: datetime | None = None) -> dict:
    fn = PARSERS.get(source_type)
    if fn is None:
        raise ParseError(f"unsupported source type {source_type}")
    try:
        ev = fn(raw, now)
    except ParseError:
        raise
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as e:
        raise ParseError(f"malformed {source_type} record: {e}") from e
    if ev["severity"] not in SEV_ORDER:
        raise ParseError("invalid severity")
    return ev
