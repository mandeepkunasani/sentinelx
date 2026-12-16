"""Threat Intelligence Service (Phase 9).

Enrichment only: a feed hit raises an alert's risk score and explains why; it never blocks
anything automatically. Feeds must be legitimate and documented (reference_url is required).
"""
import csv
import io
import ipaddress
import json
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy import and_, func, or_, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.audit import audit
from app.core.db import SessionLocal, get_db
from app.core.deps import Principal, require
from app.models import Alert, ThreatIndicator, ThreatSource

log = logging.getLogger("sentinelx.intel")
router = APIRouter(prefix="/api/v1/intel", tags=["threat-intel"])

_DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$")


def classify(value: str) -> tuple[str, str]:
    """Normalize an indicator and infer its type. Raises ValueError if unrecognized."""
    v = value.strip().strip("\"'").lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(v)
        return ("ipv4" if ip.version == 4 else "ipv6"), str(ip)
    except ValueError:
        pass
    if v.startswith(("http://", "https://")):
        return "url", v[:2048]
    if _SHA256.match(v):
        return "sha256", v
    if _EMAIL.match(v):
        return "email", v
    if _DOMAIN.match(v):
        return "domain", v
    raise ValueError(f"unrecognized indicator: {value[:80]!r}")


def upsert_indicators(db: Session, org_id: uuid.UUID, source: ThreatSource, items: list[dict]) -> int:
    now = datetime.now(timezone.utc)
    rows = []
    for it in items:
        try:
            itype, val = classify(it["value"])
        except ValueError:
            continue
        conf = max(0, min(100, int(it.get("confidence", source.default_confidence))))
        rep = it.get("reputation", "malicious")
        if rep not in ("malicious", "suspicious", "benign", "unknown"):
            rep = "unknown"
        ttl = it.get("ttl_days", 30)
        rows.append({"id": uuid.uuid4(), "organization_id": org_id, "source_id": source.id, "indicator_type": itype,
                     "value": val, "reputation": rep, "confidence": conf, "tags": it.get("tags", [])[:20],
                     "last_checked_at": now, "expires_at": now + timedelta(days=ttl) if ttl else None,
                     "history": [{"at": now.isoformat(), "reputation": rep, "confidence": conf}]})
    if not rows:
        return 0
    uniq = {(r["indicator_type"], r["value"]): r for r in rows}.values()
    stmt = insert(ThreatIndicator).values(list(uniq))
    stmt = stmt.on_conflict_do_update(
        constraint="uq_indicator_per_source",
        set_={"reputation": stmt.excluded.reputation, "confidence": stmt.excluded.confidence,
              "tags": stmt.excluded.tags, "last_checked_at": stmt.excluded.last_checked_at,
              "expires_at": stmt.excluded.expires_at, "updated_at": func.now(),
              # keep the last 50 observations
              "history": text("(SELECT jsonb_agg(x) FROM (SELECT x FROM jsonb_array_elements("
                              "threat_indicators.history || excluded.history) x "
                              "ORDER BY x->>'at' DESC LIMIT 50) s)")})
    db.execute(stmt)
    return len(uniq)


def lookup_many(org_id: str, values: set[str]) -> dict[str, dict]:
    """Best live (non-expired) indicator per value across enabled sources."""
    if not values:
        return {}
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        rows = db.execute(
            select(ThreatIndicator, ThreatSource.name).join(ThreatSource)
            .where(ThreatIndicator.organization_id == uuid.UUID(org_id), ThreatIndicator.value.in_(list(values)),
                   ThreatSource.is_enabled,
                   or_(ThreatIndicator.expires_at.is_(None), ThreatIndicator.expires_at > now))).all()
    best: dict[str, dict] = {}
    for ind, src in rows:
        cur = best.get(ind.value)
        if cur is None or ind.confidence > cur["confidence"]:
            best[ind.value] = {"reputation": ind.reputation, "confidence": ind.confidence, "source": src,
                               "tags": ind.tags, "indicator_id": str(ind.id)}
    return best


# ---------------------------------------------------------------- feed parsing
def parse_feed(content: str, fmt: str, column: str | None = None) -> list[dict]:
    out: list[dict] = []
    if fmt == "plain":
        for line in content.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                out.append({"value": line.split()[0]})
    elif fmt == "csv":
        lines = [ln for ln in content.splitlines() if ln and not ln.startswith("#")]
        reader = csv.DictReader(lines)
        col = column or (reader.fieldnames or ["value"])[0]
        for row in reader:
            if row.get(col):
                item = {"value": row[col]}
                if row.get("confidence", "").isdigit():
                    item["confidence"] = int(row["confidence"])
                if row.get("reputation"):
                    item["reputation"] = row["reputation"].lower()
                if row.get("tags"):
                    item["tags"] = [t.strip() for t in row["tags"].split(";") if t.strip()]
                out.append(item)
    elif fmt == "json":  # [{"value":..,"confidence":..,"reputation":..,"tags":[..]}] or STIX-lite bundle
        data = json.loads(content)
        if isinstance(data, dict) and data.get("type") == "bundle":
            for o in data.get("objects", []):
                if o.get("type") == "indicator" and (m := re.search(r"value\s*=\s*'([^']+)'", o.get("pattern", ""))):
                    out.append({"value": m.group(1), "confidence": o.get("confidence", 50),
                                "tags": o.get("labels", [])})
        elif isinstance(data, list):
            out = [d for d in data if isinstance(d, dict) and d.get("value")]
    else:
        raise ValueError("format must be plain, csv or json")
    return out


def sync_source(db: Session, source: ThreatSource, client: httpx.Client | None = None) -> dict:
    feed_url = (source.reference_url if source.provider == "http_feed" else None)
    if not feed_url:
        raise ValueError("source has no feed URL (provider must be http_feed)")
    fmt = "plain"
    if feed_url.endswith(".csv"):
        fmt = "csv"
    elif feed_url.endswith(".json"):
        fmt = "json"
    headers = {"User-Agent": "SENTINELX/1.0 (+defensive threat intel)"}
    if source.api_key_secret_ref:
        import os
        key = os.environ.get(source.api_key_secret_ref)
        if key:
            headers["Authorization"] = f"Bearer {key}"
    c = client or httpx.Client(timeout=20, follow_redirects=True)
    try:
        resp = c.get(feed_url, headers=headers)
        resp.raise_for_status()
        if len(resp.content) > 50 * 1024 * 1024:
            raise ValueError("feed larger than 50 MiB")
        n = upsert_indicators(db, source.organization_id, source, parse_feed(resp.text, fmt))
        source.last_sync_status = "ok"
        return {"imported": n}
    except Exception as e:
        source.last_sync_status = "error"
        raise ValueError(f"feed sync failed: {e}") from e
    finally:
        source.last_sync_at = datetime.now(timezone.utc)


def expire_indicators(db: Session, grace_days: int = 30) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=grace_days)
    res = db.execute(ThreatIndicator.__table__.delete().where(ThreatIndicator.expires_at < cutoff))
    return res.rowcount or 0


# ---------------------------------------------------------------- API
class SourceIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    provider: str = Field(min_length=2, max_length=80, description="'http_feed' to enable URL sync, or e.g. 'manual'")
    reference_url: HttpUrl
    default_confidence: int = Field(50, ge=0, le=100)
    refresh_interval_minutes: int = Field(60, ge=5, le=10080)
    api_key_secret_ref: str | None = Field(None, max_length=200, pattern=r"^[A-Z0-9_]+$")
    is_enabled: bool = True


class IndicatorIn(BaseModel):
    source_id: uuid.UUID
    value: str = Field(min_length=3, max_length=2048)
    reputation: str = Field("malicious", pattern="^(malicious|suspicious|benign|unknown)$")
    confidence: int = Field(70, ge=0, le=100)
    tags: list[str] = Field(default_factory=list, max_length=20)
    ttl_days: int | None = Field(30, ge=1, le=3650)


def source_out(s: ThreatSource, count: int | None = None) -> dict:
    return {"id": str(s.id), "name": s.name, "provider": s.provider, "reference_url": s.reference_url,
            "default_confidence": s.default_confidence, "refresh_interval_minutes": s.refresh_interval_minutes,
            "is_enabled": s.is_enabled, "has_api_key": bool(s.api_key_secret_ref),
            "last_sync_at": s.last_sync_at.isoformat() if s.last_sync_at else None,
            "last_sync_status": s.last_sync_status, "indicator_count": count}


def _source(db, p, sid) -> ThreatSource:
    s = db.get(ThreatSource, sid)
    if not s or s.organization_id != p.org_id:
        raise HTTPException(404, "Threat source not found")
    return s


@router.get("/sources")
def list_sources(p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db)) -> list[dict]:
    counts = dict(db.execute(select(ThreatIndicator.source_id, func.count()).where(
        ThreatIndicator.organization_id == p.org_id).group_by(ThreatIndicator.source_id)).all())
    return [source_out(s, counts.get(s.id, 0)) for s in
            db.scalars(select(ThreatSource).where(ThreatSource.organization_id == p.org_id).order_by(ThreatSource.name))]


@router.post("/sources", status_code=201)
def create_source(body: SourceIn, p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    s = ThreatSource(organization_id=p.org_id, **body.model_dump(mode="json"))
    db.add(s)
    db.flush()
    audit(db, p, "intel.source_create", "threat_source", s.id, details={"name": s.name})
    db.commit()
    return source_out(s, 0)


@router.patch("/sources/{source_id}")
def update_source(source_id: uuid.UUID, body: SourceIn, p: Principal = Depends(require("intel:write")),
                  db: Session = Depends(get_db)):
    s = _source(db, p, source_id)
    for k, v in body.model_dump(mode="json").items():
        setattr(s, k, v)
    audit(db, p, "intel.source_update", "threat_source", s.id)
    db.commit()
    return source_out(s)


@router.post("/sources/{source_id}/import")
async def import_file(source_id: uuid.UUID, file: UploadFile = File(...),
                      fmt: str = Query("plain", pattern="^(plain|csv|json)$"), column: str | None = None,
                      p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)) -> dict:
    s = _source(db, p, source_id)
    data = (await file.read(20 * 1024 * 1024)).decode("utf-8", errors="replace")
    try:
        items = parse_feed(data, fmt, column)
    except (ValueError, json.JSONDecodeError) as e:
        raise HTTPException(400, f"could not parse feed: {e}")
    n = upsert_indicators(db, p.org_id, s, items)
    s.last_sync_at, s.last_sync_status = datetime.now(timezone.utc), "ok"
    audit(db, p, "intel.import", "threat_source", s.id, details={"file": file.filename, "indicators": n})
    db.commit()
    return {"imported": n, "parsed": len(items)}


@router.post("/sources/{source_id}/sync")
def sync(source_id: uuid.UUID, p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    s = _source(db, p, source_id)
    try:
        res = sync_source(db, s)
    except ValueError as e:
        db.commit()
        raise HTTPException(502, str(e))
    audit(db, p, "intel.sync", "threat_source", s.id, details=res)
    db.commit()
    return res


def _related_alert_counts(db: Session, org_id, values: list[str]) -> dict[str, int]:
    if not values:
        return {}
    return dict(db.execute(select(Alert.entity_value, func.count()).where(
        Alert.organization_id == org_id, Alert.entity_value.in_(values)).group_by(Alert.entity_value)).all())


def indicator_out(i: ThreatIndicator, source_name: str, related: int = 0) -> dict:
    now = datetime.now(timezone.utc)
    return {"id": str(i.id), "type": i.indicator_type.value, "value": i.value, "reputation": i.reputation,
            "confidence": i.confidence, "source": source_name, "source_id": str(i.source_id), "tags": i.tags,
            "first_seen_at": i.first_seen_at.isoformat(), "last_checked_at": i.last_checked_at.isoformat(),
            "expires_at": i.expires_at.isoformat() if i.expires_at else None,
            "expired": bool(i.expires_at and i.expires_at < now), "related_alerts": related, "history": i.history}


@router.get("/indicators")
def list_indicators(p: Principal = Depends(require("intel:read")), db: Session = Depends(get_db),
                    q: str | None = Query(None, max_length=200), type: str | None = None,
                    reputation: str | None = None, include_expired: bool = False,
                    limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)) -> dict:
    conds = [ThreatIndicator.organization_id == p.org_id]
    if q:
        conds.append(ThreatIndicator.value.ilike(f"%{q.lower()}%"))
    if type:
        conds.append(ThreatIndicator.indicator_type == type)
    if reputation:
        conds.append(ThreatIndicator.reputation == reputation)
    if not include_expired:
        conds.append(or_(ThreatIndicator.expires_at.is_(None), ThreatIndicator.expires_at > func.now()))
    total = db.scalar(select(func.count()).select_from(ThreatIndicator).where(and_(*conds)))
    rows = db.execute(select(ThreatIndicator, ThreatSource.name).join(ThreatSource).where(and_(*conds))
                      .order_by(ThreatIndicator.last_checked_at.desc()).limit(limit).offset(offset)).all()
    rel = _related_alert_counts(db, p.org_id, [i.value for i, _ in rows])
    return {"total": total, "items": [indicator_out(i, n, rel.get(i.value, 0)) for i, n in rows]}


@router.post("/indicators", status_code=201)
def add_indicator(body: IndicatorIn, p: Principal = Depends(require("intel:write")), db: Session = Depends(get_db)):
    s = _source(db, p, body.source_id)
    try:
        classify(body.value)
    except ValueError as e:
        raise HTTPException(400, str(e))
    upsert_indicators(db, p.org_id, s, [body.model_dump()])
    audit(db, p, "intel.indicator_add", "threat_indicator", body.value)
    db.commit()
    return {"added": True}


@router.delete("/indicators/{indicator_id}", status_code=204)
def delete_indicator(indicator_id: uuid.UUID, p: Principal = Depends(require("intel:write")),
                     db: Session = Depends(get_db)):
    i = db.get(ThreatIndicator, indicator_id)
    if not i or i.organization_id != p.org_id:
        raise HTTPException(404, "Indicator not found")
    audit(db, p, "intel.indicator_delete", "threat_indicator", i.value)
    db.delete(i)
    db.commit()


@router.get("/lookup")
def lookup(value: str = Query(..., max_length=2048), p: Principal = Depends(require("intel:read")),
           db: Session = Depends(get_db)) -> dict:
    try:
        itype, val = classify(value)
    except ValueError as e:
        raise HTTPException(400, str(e))
    rows = db.execute(select(ThreatIndicator, ThreatSource.name).join(ThreatSource).where(
        ThreatIndicator.organization_id == p.org_id, ThreatIndicator.value == val)).all()
    alerts = db.scalars(select(Alert).where(Alert.organization_id == p.org_id, Alert.entity_value == val)
                        .order_by(Alert.created_at.desc()).limit(20))
    return {"value": val, "type": itype, "matches": [indicator_out(i, n) for i, n in rows],
            "related_alerts": [{"id": str(a.id), "short_id": a.short_id, "title": a.title,
                                "severity": a.severity.value, "status": a.status.value} for a in alerts],
            "note": "Reputation is enrichment context. SENTINELX never blocks automatically on a feed match."}
