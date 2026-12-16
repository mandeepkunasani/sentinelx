"""Model management API (Phases 14 & 17): registry, validation, approval, rollback, thresholds,
training jobs, evaluation reports and monitoring. No model reaches production without an explicit
human approval (also enforced by a DB constraint)."""
import hashlib
import threading
import traceback
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, require
from app.models import DetectionModel, DetectionRule, ModelMonitoringSnapshot, ModelVersion, Organization
from app.models.base import ModelStage

router = APIRouter(prefix="/api/v1/models", tags=["models"])
internal = APIRouter(prefix="/internal/ml", tags=["internal"])
_jobs: dict[str, dict] = {}


def version_out(v: ModelVersion, full: bool = False) -> dict:
    m = v.metrics or {}
    d = {"id": str(v.id), "version": v.version, "stage": v.stage.value, "training_dataset": v.training_dataset,
         "created_at": v.created_at.isoformat(), "approved_at": v.approved_at.isoformat() if v.approved_at else None,
         "approved_by_id": str(v.approved_by_id) if v.approved_by_id else None,
         "decision_threshold": v.decision_threshold, "artifact_sha256": v.artifact_sha256,
         "mlflow_run_id": v.mlflow_run_id,
         "summary": {k: m.get(k) for k in ("precision", "recall", "f1", "roc_auc", "pr_auc", "false_positive_rate",
                                          "false_negative_rate", "threshold_rule", "inference_ms_per_row_batch")}}
    if full:
        d |= {"metrics": m, "feature_schema": {k: v.feature_schema.get(k) for k in ("features", "split")},
              "artifact_uri": v.artifact_uri}
    return d


def _model(db, p, model_id) -> DetectionModel:
    m = db.get(DetectionModel, model_id)
    if not m or m.organization_id != p.org_id:
        raise HTTPException(404, "Model not found")
    return m


def _version(db, p, version_id) -> ModelVersion:
    v = db.scalar(select(ModelVersion).where(ModelVersion.id == version_id).with_for_update())
    if not v or v.model.organization_id != p.org_id:
        raise HTTPException(404, "Model version not found")
    return v


@router.get("")
def list_models(p: Principal = Depends(require("models:read")), db: Session = Depends(get_db)) -> list[dict]:
    out = []
    for m in db.scalars(select(DetectionModel).where(DetectionModel.organization_id == p.org_id)
                        .order_by(DetectionModel.name)):
        rules = db.scalars(select(DetectionRule).where(DetectionRule.detection_model_id == m.id)).all()
        prod = next((v for v in m.versions if v.stage == ModelStage.PRODUCTION), None)
        out.append({"id": str(m.id), "name": m.name, "algorithm": m.algorithm, "task": m.task,
                    "description": m.description, "production_version": version_out(prod) if prod else None,
                    "versions": [version_out(v) for v in sorted(m.versions, key=lambda v: -v.version)],
                    "rules": [{"id": str(r.id), "key": r.key, "enabled": r.is_enabled} for r in rules]})
    return out


@router.get("/versions/{version_id}")
def get_version(version_id: uuid.UUID, p: Principal = Depends(require("models:read")),
                db: Session = Depends(get_db)) -> dict:
    v = _version(db, p, version_id)
    snaps = db.scalars(select(ModelMonitoringSnapshot).where(ModelMonitoringSnapshot.model_version_id == v.id)
                       .order_by(ModelMonitoringSnapshot.created_at.desc()).limit(48))
    return version_out(v, full=True) | {"model": {"id": str(v.model.id), "name": v.model.name,
                                                  "algorithm": v.model.algorithm},
                                        "monitoring": [{"created_at": s.created_at.isoformat(), "n": s.n_predictions,
                                                        "positive_rate": s.positive_rate, "max_psi": s.max_psi,
                                                        "feature_psi": s.feature_psi, "drift": s.drift_detected,
                                                        "score_histogram": s.score_histogram} for s in snaps]}


class ValidateIn(BaseModel):
    min_recall: float = Field(0.5, ge=0, le=1)
    max_false_positive_rate: float = Field(0.05, ge=0, le=1)


@router.post("/versions/{version_id}/validate")
def validate(version_id: uuid.UUID, body: ValidateIn, p: Principal = Depends(require("models:approve")),
             db: Session = Depends(get_db)) -> dict:
    """Gate before approval: artifact integrity + it loads + it scores + held-out metrics meet the bar."""
    from app.ml.inference import _score_with, load_version
    v = _version(db, p, version_id)
    checks = []
    path = Path(v.artifact_uri)
    ok_hash = path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == v.artifact_sha256
    checks.append({"check": "artifact sha256 matches registry", "passed": ok_hash})
    loaded = False
    if ok_hash:
        try:
            art = load_version(v)
            res = _score_with(art, {"duration": 0.5, "bytes_out": 800, "bytes_in": 5000, "packets_out": 6,
                                    "packets_in": 8, "transport": "tcp", "conn_state": "SF", "dst_port": 443,
                                    "conn_count_60s": 3, "distinct_dst_ports_60s": 1, "distinct_dst_hosts_60s": 1,
                                    "fail_ratio_60s": 0.0})
            loaded = isinstance(res["score"], float)
        except Exception as e:
            checks.append({"check": "artifact loads and scores", "passed": False, "error": repr(e)[:300]})
    if ok_hash:
        checks.append({"check": "artifact loads and scores a sample", "passed": loaded})
    m = v.metrics or {}
    rec, fpr = m.get("recall"), m.get("false_positive_rate")
    checks.append({"check": f"held-out recall >= {body.min_recall}", "passed": rec is not None and rec >= body.min_recall,
                   "value": rec})
    checks.append({"check": f"held-out FPR <= {body.max_false_positive_rate}",
                   "passed": fpr is not None and fpr <= body.max_false_positive_rate, "value": fpr})
    passed = all(c["passed"] for c in checks)
    if passed and v.stage == ModelStage.CANDIDATE:
        v.stage = ModelStage.VALIDATED
    v.metrics = {**m, "validation_checks": {"at": datetime.now(timezone.utc).isoformat(), "by": p.email,
                                            "passed": passed, "checks": checks}}
    audit(db, p, "model.validate", "model_version", v.id, details={"passed": passed})
    db.commit()
    return {"passed": passed, "stage": v.stage.value, "checks": checks}


class ApproveIn(BaseModel):
    decision_threshold: float | None = Field(None, ge=0, le=1)
    note: str = Field(min_length=5, max_length=2000)


def _promote(db: Session, p: Principal, v: ModelVersion, note: str, action: str) -> dict:
    now = datetime.now(timezone.utc)
    prev = db.scalar(select(ModelVersion).where(ModelVersion.model_id == v.model_id,
                                                ModelVersion.stage == ModelStage.PRODUCTION).with_for_update())
    if prev and prev.id != v.id:
        prev.stage = ModelStage.ARCHIVED
        db.flush()  # free the one-production-per-model slot before promoting
    v.stage, v.approved_by_id, v.approved_at = ModelStage.PRODUCTION, p.user_id, now
    v.metrics = {**(v.metrics or {}), "approval": {"at": now.isoformat(), "by": p.email, "note": note,
                                                   "action": action,
                                                   "replaced_version": prev.version if prev and prev.id != v.id else None}}
    audit(db, p, f"model.{action}", "model_version", v.id,
          details={"model": v.model.name, "version": v.version, "replaced": str(prev.id) if prev else None})
    db.commit()
    from app.ml.inference import invalidate
    invalidate(str(v.model_id))
    return {"production_version": v.version, "archived_version": prev.version if prev and prev.id != v.id else None}


@router.post("/versions/{version_id}/approve")
def approve(version_id: uuid.UUID, body: ApproveIn, p: Principal = Depends(require("models:approve")),
            db: Session = Depends(get_db)) -> dict:
    v = _version(db, p, version_id)
    if v.stage != ModelStage.VALIDATED:
        raise HTTPException(409, "Only a validated version can be approved (run /validate first)")
    if body.decision_threshold is not None:
        v.decision_threshold = body.decision_threshold
    return _promote(db, p, v, body.note, "approve")


class RollbackIn(BaseModel):
    version_id: uuid.UUID
    note: str = Field(min_length=5, max_length=2000)


@router.post("/{model_id}/rollback")
def rollback(model_id: uuid.UUID, body: RollbackIn, p: Principal = Depends(require("models:approve")),
             db: Session = Depends(get_db)) -> dict:
    _model(db, p, model_id)
    v = _version(db, p, body.version_id)
    if v.model_id != model_id:
        raise HTTPException(400, "Version belongs to another model")
    if v.stage == ModelStage.PRODUCTION:
        raise HTTPException(409, "Already in production")
    if not (v.approved_at or v.stage == ModelStage.VALIDATED):
        raise HTTPException(409, "Can only roll back to a version that was previously approved or validated")
    return _promote(db, p, v, body.note, "rollback")


@router.post("/versions/{version_id}/archive")
def archive(version_id: uuid.UUID, p: Principal = Depends(require("models:approve")), db: Session = Depends(get_db)):
    v = _version(db, p, version_id)
    was = v.stage.value
    v.stage = ModelStage.ARCHIVED
    audit(db, p, "model.archive", "model_version", v.id, details={"from": was})
    db.commit()
    from app.ml.inference import invalidate
    invalidate(str(v.model_id))
    return {"stage": "archived", "was": was}


class ThresholdIn(BaseModel):
    decision_threshold: float | None = Field(None, ge=0, le=1,
                                             description="Classifier: probability cut-off. Anomaly model: benign "
                                                         "percentile (e.g. 0.995). null = trained default.")


@router.put("/versions/{version_id}/threshold")
def set_threshold(version_id: uuid.UUID, body: ThresholdIn, p: Principal = Depends(require("models:approve")),
                  db: Session = Depends(get_db)) -> dict:
    v = _version(db, p, version_id)
    old = v.decision_threshold
    v.decision_threshold = body.decision_threshold
    audit(db, p, "model.threshold", "model_version", v.id, details={"from": old, "to": body.decision_threshold})
    db.commit()
    return {"decision_threshold": v.decision_threshold}


class TrainIn(BaseModel):
    dataset: str = Field("synthetic", pattern="^(synthetic|unsw-nb15|cic-ids2017|cse-cic-ids2018)$")
    paths: list[str] = Field(default_factory=list)
    models: list[str] | None = None


@router.post("/train", status_code=202)
def train(body: TrainIn, p: Principal = Depends(require("models:approve")), db: Session = Depends(get_db)) -> dict:
    """Starts a training job. New versions are registered as *candidates* only."""
    if any(j["status"] == "running" for j in _jobs.values()):
        raise HTTPException(409, "A training job is already running")
    base = Path(get_settings().model_dir).resolve() / "datasets"
    for path in body.paths:  # only datasets the admin placed in the dataset folder
        if not Path(path).resolve().is_relative_to(base):
            raise HTTPException(400, f"dataset paths must be inside {base}")
    org = db.get(Organization, p.org_id)
    job_id = uuid.uuid4().hex[:12]
    _jobs[job_id] = {"id": job_id, "status": "running", "started_at": datetime.now(timezone.utc).isoformat(),
                     "dataset": body.dataset, "by": p.email}
    audit(db, p, "model.train", "detection_model", None, details={"dataset": body.dataset, "job": job_id})
    db.commit()

    def run():
        from app.ml.datasets import load
        from app.ml.train import markdown_report, register, train_all
        try:
            df = load(body.dataset, body.paths or None)
            results = train_all(df, body.dataset, models=body.models)
            _jobs[job_id] |= {"status": "succeeded", "versions": register(org.slug, results),
                              "report": markdown_report(results, body.dataset)}
        except Exception as e:
            _jobs[job_id] |= {"status": "failed", "error": "".join(traceback.format_exception_only(e))[:2000]}
        _jobs[job_id]["finished_at"] = datetime.now(timezone.utc).isoformat()

    threading.Thread(target=run, daemon=True).start()
    return _jobs[job_id]


@router.get("/train/{job_id}")
def job(job_id: str, p: Principal = Depends(require("models:read"))) -> dict:
    if job_id not in _jobs:
        raise HTTPException(404, "Job not found (jobs are kept in memory of the API process)")
    return _jobs[job_id]


@router.post("/monitoring/run")
def monitoring_run(p: Principal = Depends(require("models:approve"))) -> list[dict]:
    from app.ml.monitoring import run_monitoring
    return run_monitoring()


class ScoreIn(BaseModel):
    model_id: uuid.UUID
    features: dict


@router.post("/score")
def score(body: ScoreIn, p: Principal = Depends(require("models:read")), db: Session = Depends(get_db)) -> dict:
    """Ad-hoc inference against the production version (analyst 'what would the model say?')."""
    _model(db, p, body.model_id)
    from app.ml.inference import score_local
    res = score_local(str(body.model_id), body.features)
    if res is None:
        raise HTTPException(409, "No production version for this model")
    return res


@internal.post("/score")
def internal_score(body: ScoreIn, x_internal_token: str | None = Header(default=None)) -> dict:
    """Used by detection workers when SENTINELX_ML_INFERENCE_URL points at a separate ML service."""
    expected = hashlib.sha256(("internal:" + get_settings().jwt_secret).encode()).hexdigest()[:32]
    if get_settings().env == "production" and x_internal_token != expected:
        raise HTTPException(401, "internal token required")
    from app.ml.inference import score_local
    return {"result": score_local(str(body.model_id), body.features)}


class ScoreBatchIn(BaseModel):
    model_id: uuid.UUID
    rows: list[dict] = Field(max_length=5000)


@internal.post("/score_batch")
def internal_score_batch(body: ScoreBatchIn, x_internal_token: str | None = Header(default=None)) -> dict:
    expected = hashlib.sha256(("internal:" + get_settings().jwt_secret).encode()).hexdigest()[:32]
    if get_settings().env == "production" and x_internal_token != expected:
        raise HTTPException(401, "internal token required")
    from app.ml.inference import score_local_batch
    return {"results": score_local_batch(str(body.model_id), body.rows)}
