"""User & Entity Behavior Analytics (Phase 8).

Per-user baseline (entity_baselines.stats):
  hours[24]        successful-login hour histogram (UTC)
  ips{ip: iso}     source IPs seen with a successful login
  devices{name: iso}  hosts/workstations used
  fail_days{date: n}  failed logins per day (last 30 days)
  allow{detector: [values]}  analyst-confirmed benign values (false-positive feedback)

Detectors only fire once a user has `min_history` observations: a new account has no
baseline, so "unusual" would mean nothing. Parameters live in each behavioral rule's
definition so admins can tune them.
"""
import copy
import statistics
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.bus import T, envelope, get_bus
from app.core.db import SessionLocal
from app.core.deps import get_redis
from app.models import EntityBaseline
from app.services.detection import _activity, load_rules

DEFAULTS = {"min_history": 20, "min_hour_probability": 0.02, "max_known_ips": 200, "spike_min": 10,
            "spike_sigma": 3.0}


def _empty() -> dict:
    return {"hours": [0] * 24, "ips": {}, "devices": {}, "fail_days": {}, "allow": {}, "success": 0, "failed": 0}


def _lock_baseline(db: Session, org: uuid.UUID, username: str) -> EntityBaseline:
    db.execute(insert(EntityBaseline).values(id=uuid.uuid4(), organization_id=org, entity_type="user",
                                             entity_value=username, stats=_empty(), observations=0)
               .on_conflict_do_nothing(constraint="uq_baseline_entity"))
    return db.scalar(select(EntityBaseline).where(EntityBaseline.organization_id == org,
                                                  EntityBaseline.entity_type == "user",
                                                  EntityBaseline.entity_value == username).with_for_update())


def hour_probability(hours: list[int], h: int) -> float:
    total = sum(hours)
    if not total:
        return 1.0
    smoothed = hours[h] + 0.5 * hours[(h - 1) % 24] + 0.5 * hours[(h + 1) % 24]
    return smoothed / total


def _trim(d: dict, keep: int) -> dict:
    return dict(sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:keep])


def evaluate(stats: dict, ev: dict, rules: dict[str, dict]) -> list[tuple[str, dict, str]]:
    """Pure function: returns [(detector, factors, title)] for this auth event against the baseline."""
    out = []
    t = datetime.fromisoformat(ev["event_time"])
    user, ip = ev.get("username"), ev.get("src_ip")
    device = (ev.get("fields") or {}).get("workstation")  # client device; `hostname` is the server
    allow = stats.get("allow", {})
    obs = stats.get("success", 0)

    def p(det: str, k: str):
        return {**DEFAULTS, **(rules[det]["definition"])}.get(k)

    if ev["action"] == "login_success":
        if "login_time" in rules and obs >= p("login_time", "min_history"):
            prob = hour_probability(stats["hours"], t.hour)
            if prob < p("login_time", "min_hour_probability") and t.hour not in allow.get("login_time", []):
                usual = sorted(range(24), key=lambda h: stats["hours"][h], reverse=True)[:3]
                out.append(("login_time", {"login_hour_utc": t.hour, "hour_probability": round(prob, 4),
                                           "threshold": p("login_time", "min_hour_probability"),
                                           "usual_hours_utc": usual, "baseline_logins": obs},
                            f"{user} logged in at {t.hour:02d}:00 UTC, unusual for this account"))
        if ip and "new_source_ip" in rules and obs >= p("new_source_ip", "min_history") \
                and ip not in stats["ips"] and ip not in allow.get("new_source_ip", []):
            out.append(("new_source_ip", {"new_ip": ip, "known_ips": len(stats["ips"]), "baseline_logins": obs},
                        f"{user} logged in from a never-seen IP {ip}"))
        if device and "new_device" in rules and obs >= p("new_device", "min_history") \
                and stats["devices"] and device not in stats["devices"] and device not in allow.get("new_device", []):
            out.append(("new_device", {"new_device": device, "known_devices": len(stats["devices"])},
                        f"{user} logged in on a new device {device}"))
    elif ev["action"] == "login_failed" and "failed_spike" in rules:
        today = t.date().isoformat()
        hist = [n for d, n in stats["fail_days"].items() if d != today]
        n_today = stats["fail_days"].get(today, 0) + 1
        if len(hist) >= 7:
            mu, sd = statistics.mean(hist), statistics.pstdev(hist) or 1.0
            limit = max(int(p("failed_spike", "spike_min")), int(mu + p("failed_spike", "spike_sigma") * sd) + 1)
            if n_today == limit:  # fire once, at the moment today's count crosses the limit
                out.append(("failed_spike", {"failed_today": n_today, "baseline_mean": round(mu, 2),
                                             "baseline_std": round(sd, 2), "days_of_history": len(hist)},
                            f"Failed logins for {user} spiked to {n_today} today (baseline {mu:.1f}/day)"))
    return out


def update(stats: dict, ev: dict, max_ips: int = 200) -> None:
    t = datetime.fromisoformat(ev["event_time"])
    if ev["action"] == "login_success":
        stats["hours"][t.hour] += 1
        stats["success"] = stats.get("success", 0) + 1
        if ev.get("src_ip"):
            stats["ips"][ev["src_ip"]] = ev["event_time"]
            if len(stats["ips"]) > max_ips:
                stats["ips"] = _trim(stats["ips"], max_ips)
        device = (ev.get("fields") or {}).get("workstation")  # client device; `hostname` is the server
        if device:
            stats["devices"][device] = ev["event_time"]
            if len(stats["devices"]) > max_ips:
                stats["devices"] = _trim(stats["devices"], max_ips)
    elif ev["action"] == "login_failed":
        stats["failed"] = stats.get("failed", 0) + 1
        d = t.date().isoformat()
        stats["fail_days"][d] = stats["fail_days"].get(d, 0) + 1
        cutoff = (t - timedelta(days=30)).date().isoformat()
        stats["fail_days"] = {k: v for k, v in stats["fail_days"].items() if k >= cutoff}


def _lock_baselines(db: Session, org: uuid.UUID, users: list[str]) -> dict[str, EntityBaseline]:
    """One upsert + one SELECT ... FOR UPDATE for every user in the batch. Rows are locked in
    sorted order so concurrent workers can't deadlock."""
    users = sorted(set(users))
    db.execute(insert(EntityBaseline).values([
        {"id": uuid.uuid4(), "organization_id": org, "entity_type": "user", "entity_value": u, "stats": _empty(),
         "observations": 0} for u in users]).on_conflict_do_nothing(constraint="uq_baseline_entity"))
    rows = db.scalars(select(EntityBaseline).where(
        EntityBaseline.organization_id == org, EntityBaseline.entity_type == "user",
        EntityBaseline.entity_value.in_(users)).order_by(EntityBaseline.entity_value).with_for_update())
    return {b.entity_value: b for b in rows}


def handle_auth(env: dict) -> None:
    org = env["org"]
    rules = {r["definition"].get("detector"): r for r in load_rules(org) if r["type"] == "behavioral"}
    if not rules:
        return
    events = sorted((e for e in env["items"] if e.get("username") and e["action"] in ("login_success", "login_failed")),
                    key=lambda e: e["event_time"])
    if not events:
        return
    activities = []
    r = get_redis()
    with SessionLocal() as db:
        baselines = _lock_baselines(db, uuid.UUID(org), [e["username"][:255] for e in events])
        working = {u: {**_empty(), **copy.deepcopy(b.stats or {})} for u, b in baselines.items()}
        for ev in events:
            user = ev["username"][:255]
            stats = working[user]
            for det, factors, title in evaluate(stats, ev, rules):
                if not r.set(f"sx:cool:{org}:{det}:{user}", "1", nx=True, ex=60):
                    continue  # same detector already fired for this user in the last minute
                activities.append(_activity(rules[det], ev, "username", ev["username"], factors, [ev["id"]], title,
                                            "behavior_anomaly"))
            update(stats, ev)
        for u, stats in working.items():
            baselines[u].stats = stats            # new object -> JSONB change detected
            baselines[u].observations = stats["success"] + stats["failed"]
        db.commit()
    if activities:
        get_bus().publish(T.SUSPICIOUS, envelope(T.SUSPICIOUS, org, env.get("key"), activities, "suspicious/v1",
                                                 env.get("trace_id")))


def learn_from_false_positive(db: Session, alert) -> None:
    """Analyst says 'this was normal' -> remember the value so this user isn't flagged for it again."""
    det_map = {"login_time": "login_hour_utc", "new_source_ip": "new_ip", "new_device": "new_device"}
    rule_key = alert.correlation_key.split("|", 1)[0]
    det = rule_key.split(".")[1] if rule_key.count(".") >= 1 else rule_key  # ueba.<detector>.vN
    field = det_map.get(det)
    if not field or alert.entity_type != "username":
        return
    value = (alert.explanation.get("factors") or {}).get(field)
    if value is None:
        return
    b = _lock_baseline(db, alert.organization_id, alert.entity_value)
    stats = {**_empty(), **copy.deepcopy(b.stats or {})}  # deep copy: JSONB change detection
    allow = stats.setdefault("allow", {})
    allow[det] = list(dict.fromkeys([*allow.get(det, []), value]))[-100:]
    b.stats = stats


def rebuild_baselines(org_id: uuid.UUID, days: int = 30) -> int:
    """Recompute every user baseline from stored authentication history (admin job)."""
    since = datetime.now(timezone.utc) - timedelta(days=days)
    with SessionLocal() as db:
        rows = db.execute(text(
            "SELECT username, action, event_time, host(src_ip) AS ip, hostname, normalized->'fields'->>'workstation' AS ws "
            "FROM security_events WHERE organization_id = :o AND category = 'authentication' "
            "AND action IN ('login_success','login_failed') AND username IS NOT NULL AND event_time >= :s "
            "ORDER BY event_time"), {"o": org_id, "s": since}).all()
        per_user: dict[str, dict] = {}
        for u, action, et, ip, host, ws in rows:
            st = per_user.setdefault(u, _empty())
            update(st, {"action": action, "event_time": et.isoformat(), "src_ip": ip, "hostname": host,
                        "fields": {"workstation": ws} if ws else {}})
        for u, st in per_user.items():
            b = _lock_baseline(db, org_id, u)
            st["allow"] = (b.stats or {}).get("allow", {})
            b.stats, b.observations = st, st["success"] + st["failed"]
        db.commit()
    return len(per_user)
