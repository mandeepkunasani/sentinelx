"""Log Collection Service (Phase 4): authenticated ingestion APIs + validation at the edge."""
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, Header, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.bus import T, envelope, get_bus, record_dead_letter
from app.core import metrics
from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, require
from app.core.security import sha256_hex
from app.models import SecuritySource
from app.services.parsers import ParseError, parse

router = APIRouter(prefix="/api/v1/ingest", tags=["ingestion"])
CHUNK = 500  # items per bus envelope


class IngestIn(BaseModel):
    events: list[Any] = Field(min_length=1)
    origin: str = Field(default="ingested", pattern="^(ingested|synthetic|dataset)$")


def source_from_key(db: Session, key: str | None) -> SecuritySource:
    if not key or len(key) > 200:
        raise HTTPException(401, "Missing X-Source-Key")
    src = db.scalar(select(SecuritySource).where(SecuritySource.ingest_key_hash == sha256_hex(key)))
    if src is None or not src.is_enabled:
        raise HTTPException(401, "Unknown or disabled source key")
    return src


def submit(src: SecuritySource, records: list[Any], origin: str = "ingested") -> dict:
    """Validate each record (cheap pure parse), publish the valid ones, report the rest."""
    s = get_settings()
    if len(records) > s.max_ingest_batch:
        raise HTTPException(413, f"Batch exceeds {s.max_ingest_batch} events")
    batch_id = uuid.uuid4().hex[:16]
    received = datetime.now(timezone.utc).isoformat()
    accepted, rejected = [], []
    for i, rec in enumerate(records):
        if rec is None or rec == "" or (isinstance(rec, str) and not rec.strip()):
            rejected.append({"index": i, "reason": "empty record"})
            continue
        if not isinstance(rec, (str, dict)):
            rejected.append({"index": i, "reason": "record must be a string or object"})
            continue
        if len(rec if isinstance(rec, str) else json.dumps(rec, default=str)) > 32_768:
            rejected.append({"index": i, "reason": "record larger than 32 KiB"})
            continue
        try:
            parse(src.source_type.value, rec)
        except ParseError as e:
            rejected.append({"index": i, "reason": str(e)[:200]})
            continue
        accepted.append({"source_id": str(src.id), "source_type": src.source_type.value, "raw": rec,
                         "received_at": received, "raw_ref": f"ingest:{batch_id}#{i}", "origin": origin,
                         "default_hostname": (src.config or {}).get("hostname")})
    metrics.EVENTS_RECEIVED.labels(src.source_type.value).inc(len(accepted))
    if rejected:
        metrics.EVENTS_REJECTED.labels("validation").inc(len(rejected))
        # Not silently discarded: rejected records are kept for review in the DLQ table.
        record_dead_letter("ingest.rejected", "log-collection:validate",
                           envelope("ingest.rejected", str(src.organization_id), str(src.id),
                                    [{"index": r["index"], "reason": r["reason"],
                                      "raw": str(records[r["index"]])[:2000]} for r in rejected[:200]]),
                           ParseError(f"{len(rejected)} record(s) failed validation"), 1)
    bus = get_bus()
    for start in range(0, len(accepted), CHUNK):
        bus.publish(T.RAW, envelope(T.RAW, str(src.organization_id), str(src.id), accepted[start:start + CHUNK],
                                    "raw_event/v1"))
    return {"batch_id": batch_id, "accepted": len(accepted), "rejected": rejected}


@router.post("/events", status_code=202)
def ingest_events(body: IngestIn, request: Request, x_source_key: str | None = Header(default=None),
                  db: Session = Depends(get_db)) -> dict:
    if int(request.headers.get("content-length") or 0) > get_settings().max_ingest_bytes:
        raise HTTPException(413, "Payload too large")
    src = source_from_key(db, x_source_key)
    return submit(src, body.events, body.origin)


async def _read_lines(upload: UploadFile) -> list[Any]:
    data = await upload.read(get_settings().max_ingest_bytes + 1)
    if len(data) > get_settings().max_ingest_bytes:
        raise HTTPException(413, "File too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "File must be UTF-8 text")
    stripped = text.lstrip()
    if stripped.startswith("["):  # JSON array
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            raise HTTPException(400, "Invalid JSON array")
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.lstrip().startswith("{"):  # NDJSON
            try:
                out.append(json.loads(line))
                continue
            except json.JSONDecodeError:
                pass
        out.append(line)
    return out


@router.post("/file", status_code=202)
async def ingest_file(file: UploadFile = File(...), x_source_key: str | None = Header(default=None),
                      db: Session = Depends(get_db)) -> dict:
    src = source_from_key(db, x_source_key)
    return submit(src, await _read_lines(file))


@router.post("/sources/{source_id}/upload", status_code=202)
async def upload_for_source(source_id: uuid.UUID, file: UploadFile = File(...),
                            origin: str = "ingested",
                            p: Principal = Depends(require("sources:write")), db: Session = Depends(get_db)) -> dict:
    """Analyst/admin UI upload (e.g. a log file from an authorized lab host)."""
    if origin not in ("ingested", "synthetic", "dataset"):
        raise HTTPException(400, "invalid origin")
    src = db.get(SecuritySource, source_id)
    if not src or src.organization_id != p.org_id:
        raise HTTPException(404, "Source not found")
    res = submit(src, await _read_lines(file), origin)
    audit(db, p, "ingest.upload", "security_source", src.id, details={"file": file.filename,
                                                                       "accepted": res["accepted"]})
    db.commit()
    return res
