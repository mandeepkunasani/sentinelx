"""Threat Detection Engine (Phases 6, 7 hook, 9 hook, 10 input).

Consumes normalized events and emits *suspicious activities* (not alerts): Alert Management
decides whether an activity becomes a new alert or merges into an existing one.

Windows live in Redis sorted sets keyed by org/rule/entity and scored by *event time*, so:
  * any number of detection workers share state (Kafka keys by entity anyway),
  * replays of historical data/datasets produce the same detections as live traffic,
  * redelivery of the same event is idempotent (ZADD with the event id as member).

Rule types (definition JSON, validated by `validate_definition`):
  threshold      {"match", "group_by", "window_seconds", "threshold", "distinct"?}
  correlation    {"match", "group_by", "prior": {"match", "window_seconds", "threshold"}}
  indicator_match{"fields": [...], "min_confidence"}
  ml             {"min_confidence"} + detection_model_id
  behavioral     handled by services/ueba.py
"""
import logging
import time
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import select

from app.bus import T, envelope, get_bus
from app.core import metrics
from app.core.db import SessionLocal
from app.core.deps import get_redis
from app.models import DetectionRule
from app.services.parsers import sev_at_least

log = logging.getLogger("sentinelx.detection")

_RULE_CACHE: dict[str, tuple[float, list[dict]]] = {}
RULE_TTL = 15.0


def invalidate_rules(org_id: str | None = None) -> None:
    if org_id:
        _RULE_CACHE.pop(str(org_id), None)
    else:
        _RULE_CACHE.clear()


def load_rules(org_id: str) -> list[dict]:
    hit = _RULE_CACHE.get(org_id)
    if hit and time.monotonic() - hit[0] < RULE_TTL:
        return hit[1]
    with SessionLocal() as db:
        rules = [{"id": str(r.id), "key": r.key, "name": r.name, "type": r.rule_type.value,
                  "severity": r.severity.value, "definition": r.definition, "version": r.version,
                  "mitre": r.mitre_techniques, "suppression": r.suppression_window_seconds,
                  "model_id": str(r.detection_model_id) if r.detection_model_id else None,
                  "description": r.description}
                 for r in db.scalars(select(DetectionRule).where(DetectionRule.organization_id == uuid.UUID(org_id),
                                                                 DetectionRule.is_enabled))]
    _RULE_CACHE[org_id] = (time.monotonic(), rules)
    return rules


# ---------------------------------------------------------------- matching
def get_field(ev: dict, path: str) -> Any:
    """Top-level normalized field, dotted path ("network.dst_port", "fields.status"),
    or a bare name that falls back to the source-specific `fields`."""
    if "." not in path:
        return ev[path] if path in ev else (ev.get("fields") or {}).get(path)
    cur: Any = ev
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def matches(ev: dict, cond: dict) -> bool:
    for k, want in (cond or {}).items():
        if k == "severity_gte":
            if not sev_at_least(ev["severity"], want):
                return False
            continue
        got = get_field(ev, k)
        if isinstance(want, list):
            if got not in want:
                return False
        elif isinstance(want, bool):
            if bool(got) != want:
                return False
        elif got != want:
            return False
    return True


RULE_SCHEMAS = {
    "threshold": {"match", "group_by", "window_seconds", "threshold"},
    "correlation": {"match", "group_by", "prior"},
    "indicator_match": {"fields"},
    "ml": set(),
    "behavioral": {"detector"},
}
GROUPABLE = {"src_ip", "dst_ip", "username", "hostname", "source_id"}


def validate_definition(rule_type: str, d: dict) -> None:
    need = RULE_SCHEMAS.get(rule_type)
    if need is None:
        raise ValueError(f"unknown rule type {rule_type}")
    missing = need - set(d)
    if missing:
        raise ValueError(f"definition missing {sorted(missing)}")
    if "group_by" in d and d["group_by"] not in GROUPABLE:
        raise ValueError(f"group_by must be one of {sorted(GROUPABLE)}")
    if "window_seconds" in d and not (1 <= int(d["window_seconds"]) <= 86400):
        raise ValueError("window_seconds must be 1..86400")
    if "threshold" in d and not (1 <= int(d["threshold"]) <= 1_000_000):
        raise ValueError("threshold must be 1..1000000")
    if "match" in d and not isinstance(d["match"], dict):
        raise ValueError("match must be an object")
    if rule_type == "correlation":
        p = d["prior"]
        if not {"match", "window_seconds", "threshold"} <= set(p):
            raise ValueError("prior needs match, window_seconds, threshold")


# ---------------------------------------------------------------- Redis windows
def _ts(ev: dict) -> float:
    return datetime.fromisoformat(ev["event_time"]).timestamp()


def window_add(pipe, key: str, member: str, t: float, window: int) -> None:
    pipe.zadd(key, {member: t}, gt=True)
    pipe.zremrangebyscore(key, "-inf", t - window)
    pipe.zcard(key)
    pipe.expire(key, window * 2 + 60)


def evidence_add(pipe, key: str, event_id: str, window: int) -> None:
    pipe.lpush(key, event_id)
    pipe.ltrim(key, 0, 49)
    pipe.expire(key, window * 2 + 60)


def _activity(rule: dict, ev: dict, entity_type: str, entity: str, factors: dict, event_ids: list[str],
              title: str, category: str, confidence: float | None = None, model_version_id: str | None = None,
              severity: str | None = None) -> dict:
    return {"rule_id": rule["id"], "rule_key": rule["key"], "rule_version": rule["version"], "rule_name": rule["name"],
            "severity": severity or rule["severity"], "category": category, "entity_type": entity_type,
            "entity_value": entity, "correlation_key": f"{rule['key']}|{entity_type}={entity}"[:255],
            "first_seen": ev["event_time"], "last_seen": ev["event_time"], "event_ids": list(dict.fromkeys(event_ids)),
            "factors": factors, "title": title, "detector_confidence": confidence,
            "model_version_id": model_version_id, "mitre": rule.get("mitre") or [],
            "trigger_event_time": ev["event_time"], "description": rule.get("description", "")}


CATEGORY_BY_PREFIX = {"auth.bruteforce": "brute_force", "auth.spray": "password_spray",
                      "auth.success_after": "credential_compromise", "net.portscan": "port_scan",
                      "net.dos": "denial_of_service", "net.conn_fail": "network_anomaly", "ids.": "ids_alert",
                      "intel.": "threat_intel", "ml.": "ml_anomaly", "web.": "web_attack",
                      "win.lockout": "account_lockout", "win.priv": "privilege_change",
                      "win.log_cleared": "defense_evasion", "linux.sudo": "privilege_change",
                      "ueba.": "behavior_anomaly", "app.": "application_anomaly"}


def threat_category(rule_key: str) -> str:
    for prefix, cat in CATEGORY_BY_PREFIX.items():
        if rule_key.startswith(prefix):
            return cat
    return "other"


def eval_threshold(r, rule: dict, ev: dict, org: str) -> dict | None:
    d = rule["definition"]
    if not matches(ev, d.get("match", {})):
        return None
    group = get_field(ev, d["group_by"])
    if group in (None, ""):
        return None
    win, thr, t = int(d["window_seconds"]), int(d["threshold"]), _ts(ev)
    base = f"sx:w:{org}:{rule['id']}:{group}"
    distinct = d.get("distinct")
    member = str(get_field(ev, distinct)) if distinct else ev["id"]
    if distinct and member in ("None", ""):
        return None
    pipe = r.pipeline()
    window_add(pipe, base, member, t, win)
    evidence_add(pipe, base + ":ev", ev["id"], win)
    pipe.lrange(base + ":ev", 0, 49)
    res = pipe.execute()
    count, ev_ids = res[2], res[-1]
    if count < thr:
        return None
    # Re-emit at most once per 60 s per rule+entity; Alert Mgmt merges into the open alert.
    if not r.set(f"sx:cool:{org}:{rule['id']}:{group}", "1", nx=True, ex=60):
        return None
    what = f"{count} distinct {distinct.split('.')[-1]} values" if distinct else f"{count} event{'s' if count != 1 else ''}"
    return _activity(rule, ev, d["group_by"], str(group),
                     {"observed": count, "threshold": thr, "window_seconds": win, "measure": distinct or "count",
                      "match": d.get("match", {})},
                     ev_ids, f"{rule['name']}: {what} from {d['group_by']}={group} in {win}s",
                     threat_category(rule["key"]))


def eval_correlation(r, rule: dict, ev: dict, org: str) -> dict | None:
    d, prior = rule["definition"], rule["definition"]["prior"]
    group = get_field(ev, d["group_by"])
    if group in (None, ""):
        return None
    key = f"sx:c:{org}:{rule['id']}:{group}"
    t = _ts(ev)
    if matches(ev, prior["match"]):
        pipe = r.pipeline()
        window_add(pipe, key, ev["id"], t, int(prior["window_seconds"]))
        evidence_add(pipe, key + ":ev", ev["id"], int(prior["window_seconds"]))
        pipe.execute()
        return None
    if not matches(ev, d["match"]):
        return None
    pipe = r.pipeline()
    pipe.zremrangebyscore(key, "-inf", t - int(prior["window_seconds"]))
    pipe.zcard(key)
    pipe.lrange(key + ":ev", 0, 49)
    _, count, ev_ids = pipe.execute()
    if count < int(prior["threshold"]):
        return None
    r.delete(key)  # consume the sequence so one success doesn't fire twice
    return _activity(rule, ev, d["group_by"], str(group),
                     {"prior_events": count, "prior_threshold": int(prior["threshold"]),
                      "window_seconds": int(prior["window_seconds"]), "trigger_action": ev["action"],
                      "trigger_src_ip": ev.get("src_ip")},
                     ev_ids + [ev["id"]], f"{rule['name']}: {d['group_by']}={group} after {count} prior events",
                     threat_category(rule["key"]))


def eval_indicator(rule: dict, ev: dict, org: str, intel_hits: dict) -> list[dict]:
    d = rule["definition"]
    out = []
    for f in d["fields"]:
        v = get_field(ev, f)
        hit = intel_hits.get(str(v)) if v else None
        if hit and hit["confidence"] >= int(d.get("min_confidence", 50)) and hit["reputation"] in ("malicious",
                                                                                                    "suspicious"):
            out.append(_activity(rule, ev, f, str(v),
                                 {"indicator": v, "reputation": hit["reputation"], "confidence": hit["confidence"],
                                  "source": hit["source"], "tags": hit["tags"]},
                                 [ev["id"]], f"{rule['name']}: {f}={v} matches {hit['source']} ({hit['reputation']})",
                                 "threat_intel", confidence=hit["confidence"] / 100,
                                 severity="high" if hit["reputation"] == "malicious" and hit["confidence"] >= 80
                                 else rule["severity"]))
    return out


# ---------------------------------------------------------------- network aggregates for ML features
AGG_WINDOW = 60


def network_aggregates(r, org: str, ev: dict) -> dict:
    """Per-source 60 s aggregates. Same semantics as app.ml.features.WindowAggregator."""
    src, t = ev.get("src_ip"), _ts(ev)
    n = ev.get("network") or {}
    if not src:
        return {}
    base = f"sx:a:{org}:{src}"
    failed = n.get("conn_state") in ("S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH")
    pipe = r.pipeline()
    window_add(pipe, base + ":conn", ev["id"], t, AGG_WINDOW)
    window_add(pipe, base + ":ports", str(n.get("dst_port")), t, AGG_WINDOW)
    window_add(pipe, base + ":dsts", str(ev.get("dst_ip")), t, AGG_WINDOW)
    if failed:
        window_add(pipe, base + ":fail", ev["id"], t, AGG_WINDOW)
    else:
        pipe.zremrangebyscore(base + ":fail", "-inf", t - AGG_WINDOW)
        pipe.zcard(base + ":fail")
    res = pipe.execute()
    conn, ports, dsts = res[2], res[6], res[10]
    fails = res[14] if failed else res[13]
    return {"conn_count_60s": conn, "distinct_dst_ports_60s": ports, "distinct_dst_hosts_60s": dsts,
            "fail_ratio_60s": round(fails / conn, 4) if conn else 0.0}


# ---------------------------------------------------------------- consumer
def detect_event(r, org: str, ev: dict, rules: list[dict], intel_hits: dict) -> list[dict]:
    acts: list[dict] = []
    for rule in rules:
        t = rule["type"]
        try:
            if t == "threshold":
                a = eval_threshold(r, rule, ev, org)
                acts += [a] if a else []
            elif t == "correlation":
                a = eval_correlation(r, rule, ev, org)
                acts += [a] if a else []
            elif t == "indicator_match":
                acts += eval_indicator(rule, ev, org, intel_hits)
        except Exception:  # one broken rule must not stop the others
            log.exception("rule %s failed on event %s", rule["key"], ev.get("id"))
    return acts


def detect_ml(r, org: str, events: list[dict], rules: list[dict]) -> list[dict]:
    """Score every network event of the batch with one vectorized call per ML rule."""
    ml_rules = [x for x in rules if x["type"] == "ml" and x["model_id"]]
    net = [ev for ev in events if ev.get("network")]
    if not ml_rules or not net:
        return []
    feats = [{**ev["network"], **network_aggregates(r, org, ev)} for ev in net]
    from app.ml.inference import score_events
    acts = []
    for rule in ml_rules:
        results = score_events(org, rule["model_id"], feats)
        if not results:
            continue
        min_conf = float(rule["definition"].get("min_confidence", 0.0))
        for ev, f, res in zip(net, feats, results):
            if not (res["is_attack"] and res["confidence"] >= min_conf):
                continue
            if not r.set(f"sx:cool:{org}:{rule['id']}:{ev.get('src_ip')}", "1", nx=True, ex=60):
                continue
            acts.append(_activity(
                rule, ev, "src_ip", str(ev.get("src_ip")),
                {"model": res["model"], "model_version": res["version"], "score": res["score"],
                 "threshold": res["threshold"], "top_features": res.get("top_features", []),
                 "features": {k: f.get(k) for k in res.get("feature_names", [])[:12]}},
                [ev["id"]], f"{rule['name']}: {res['model']} v{res['version']} flagged traffic from {ev.get('src_ip')}",
                "ml_anomaly", confidence=res["confidence"], model_version_id=res["model_version_id"]))
    return acts


def handle_normalized(env: dict) -> None:
    org = env["org"]
    rules = load_rules(org)
    if not rules:
        return
    r = get_redis()
    intel_hits: dict = {}
    if any(x["type"] == "indicator_match" for x in rules):
        from app.services.intel import lookup_many
        values = {str(v) for ev in env["items"] for v in (ev.get("src_ip"), ev.get("dst_ip")) if v}
        try:
            intel_hits = lookup_many(org, values)
        except Exception:
            metrics.INTEL_UNAVAILABLE.inc()
            log.warning("threat intel unavailable; continuing without enrichment")
    activities = []
    for ev in env["items"]:
        activities += detect_event(r, org, ev, rules, intel_hits)
    activities += detect_ml(r, org, env["items"], rules)
    for ev in env["items"]:
        metrics.PIPELINE_LATENCY.observe(max(0.0, time.time() - datetime.fromisoformat(ev["received_at"]).timestamp()))
    if activities:
        get_bus().publish(T.SUSPICIOUS, envelope(T.SUSPICIOUS, org, env.get("key"), activities, "suspicious/v1",
                                                 env.get("trace_id")))


def handle_network_telemetry(env: dict) -> None:
    """Live counters for the network dashboard (bytes/connections per minute)."""
    r = get_redis()
    pipe = r.pipeline()
    for ev in env["items"]:
        minute = ev["event_time"][:16]
        n = ev.get("network") or {}
        k = f"sx:net:{env['org']}:{minute}"
        pipe.hincrby(k, "connections", 1)
        pipe.hincrby(k, "bytes", int(n.get("bytes_out") or 0) + int(n.get("bytes_in") or 0))
        pipe.expire(k, 86400)
    pipe.execute()
