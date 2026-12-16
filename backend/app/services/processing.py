"""Event Processing Service: raw -> parsed -> masked -> dedup -> stored -> fan-out."""
import hashlib
import json
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.bus import T, envelope, get_bus, record_dead_letter
from app.core import metrics
from app.core.db import SessionLocal
from app.core.security import mask_sensitive
from app.models import NetworkEvent, SecurityEvent, SecuritySource
from app.services.parsers import ParseError, parse

NET_FIELDS = ("src_port", "dst_port", "transport", "app_protocol", "duration_seconds", "bytes_out", "bytes_in",
              "packets_out", "packets_in", "conn_state", "geo_country")


def canonical_raw(raw) -> str:
    return raw.strip() if isinstance(raw, str) else json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str)


def dedup_hash(source_id: str, raw) -> str:
    return hashlib.sha256(f"{source_id}|{canonical_raw(raw)}".encode()).hexdigest()


def _mask_obj(v):
    if isinstance(v, str):
        return mask_sensitive(v)
    if isinstance(v, dict):
        return {k: ("***" if k.lower() in ("password", "passwd", "secret", "token", "api_key", "authorization")
                    else _mask_obj(x)) for k, x in v.items()}
    if isinstance(v, list):
        return [_mask_obj(x) for x in v]
    return v


def normalize_item(org_id: str, item: dict) -> dict:
    """Parse + mask one raw item into the unified event (JSON-safe). Raises ParseError."""
    ev = parse(item["source_type"], item["raw"])
    raw_str = canonical_raw(item["raw"])
    return {
        "id": str(uuid.uuid4()),
        "organization_id": org_id,
        "source_id": item["source_id"],
        "source_type": item["source_type"],
        "event_time": ev["event_time"].isoformat(),
        "received_at": item["received_at"],
        "category": ev["category"], "action": ev["action"][:64], "severity": ev["severity"],
        "description": mask_sensitive(ev["description"])[:2000],
        "src_ip": ev["src_ip"], "dst_ip": ev["dst_ip"], "protocol": (ev["protocol"] or None) and str(ev["protocol"])[:16],
        "username": (ev["username"] or None) and str(ev["username"])[:255],
        "hostname": (ev["hostname"] or item.get("default_hostname") or None),
        "dedup_hash": dedup_hash(item["source_id"], item["raw"]),
        "raw_ref": item["raw_ref"],
        "origin": item.get("origin", "ingested"),
        "fields": _mask_obj(ev["fields"]),
        "raw": mask_sensitive(raw_str)[:4000],
        "network": {k: v for k, v in (ev["network"] or {}).items() if v is not None} or None,
    }


def handle_raw(env: dict) -> None:
    """Consumer group `event-processing` on raw.security.events. Idempotent via dedup_hash."""
    org = env["org"]
    normalized, now = [], datetime.now(timezone.utc)
    for item in env["items"]:
        try:
            normalized.append(normalize_item(org, item))
        except ParseError as e:
            metrics.EVENTS_REJECTED.labels("parse_error").inc()
            record_dead_letter(T.RAW, "event-processing:parse", {**env, "items": [item]}, e, 1)
    if not normalized:
        return

    stored: list[dict] = []
    with SessionLocal() as db:
        rows = [{
            "id": uuid.UUID(e["id"]), "organization_id": uuid.UUID(org), "source_id": uuid.UUID(e["source_id"]),
            "event_time": datetime.fromisoformat(e["event_time"]), "received_at": datetime.fromisoformat(e["received_at"]),
            "ingested_at": now, "category": e["category"], "action": e["action"], "severity": e["severity"],
            "description": e["description"], "src_ip": e["src_ip"], "dst_ip": e["dst_ip"], "protocol": e["protocol"],
            "username": e["username"], "hostname": e["hostname"], "dedup_hash": e["dedup_hash"],
            "raw_ref": e["raw_ref"], "origin": e["origin"],
            "normalized": {"fields": e["fields"], "raw": e["raw"], "source_type": e["source_type"]},
        } for e in normalized]
        # Same raw line twice in one batch: keep first.
        seen, uniq = set(), []
        for r in rows:
            if r["dedup_hash"] not in seen:
                seen.add(r["dedup_hash"])
                uniq.append(r)
        result = db.execute(
            insert(SecurityEvent).values(uniq)
            .on_conflict_do_nothing(constraint="uq_events_org_dedup")
            .returning(SecurityEvent.id))
        inserted = {str(i) for i in result.scalars()}
        metrics.EVENTS_DUPLICATE.inc(len(rows) - len(inserted))
        net_rows = []
        for e in normalized:
            if e["id"] in inserted:
                e["ingested_at"] = now.isoformat()
                stored.append(e)
                metrics.EVENTS_STORED.labels(e["category"]).inc()
                if e["network"]:
                    net_rows.append({"event_id": uuid.UUID(e["id"]),
                                     **{k: e["network"].get(k) for k in NET_FIELDS}})
        if net_rows:
            db.execute(insert(NetworkEvent).values(net_rows).on_conflict_do_nothing())
        src_ids = {uuid.UUID(e["source_id"]) for e in stored}
        if src_ids:
            for s in db.scalars(select(SecuritySource).where(SecuritySource.id.in_(src_ids))):
                s.last_event_at = now
                s.health = "healthy"
        db.commit()

    if not stored:
        return
    from app.services.search import mirror_events
    mirror_events(stored)
    bus = get_bus()
    bus.publish(T.NORMALIZED, envelope(T.NORMALIZED, org, env.get("key"), stored, "normalized_event/v1",
                                       env.get("trace_id")))
    auth = [e for e in stored if e["category"] == "authentication"]
    if auth:
        bus.publish(T.AUTH, envelope(T.AUTH, org, env.get("key"), auth, "normalized_event/v1", env.get("trace_id")))
    net = [e for e in stored if e["network"]]
    if net:
        bus.publish(T.NETWORK, envelope(T.NETWORK, org, env.get("key"), net, "normalized_event/v1",
                                        env.get("trace_id")))
