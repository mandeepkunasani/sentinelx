"""ML Inference Service (Phase 7/17).

Loads only the *production* (human-approved) version of a model, verifies the artifact's
sha256 before unpickling, caches it, and scores feature dicts. If no production version exists
or the service is unreachable, scoring returns None and detection continues with rules only.
"""
import hashlib
import json
import logging
import threading
import time
import uuid
from bisect import bisect_left
from pathlib import Path

import httpx
import joblib
import numpy as np
from sqlalchemy import select

from app.core import metrics
from app.core.config import get_settings
from app.core.db import SessionLocal
from app.core.deps import get_redis
from app.ml.features import NUMERIC, build_frame
from app.models import DetectionModel, ModelVersion

log = logging.getLogger("sentinelx.inference")
_cache: dict[str, dict] = {}            # model_version_id -> loaded artifact
_prod: dict[str, tuple[float, str | None]] = {}  # detection_model_id -> (checked_at, version_id)
_lock = threading.Lock()
PROD_TTL = 10.0


class ArtifactIntegrityError(RuntimeError):
    pass


def effective_threshold(art: dict, override: float | None) -> float:
    """decision_threshold override: a probability cut-off for classifiers, or a benign-traffic
    percentile (e.g. 0.995) for anomaly models, converted to a raw score via validation quantiles."""
    if override is None:
        return float(art["threshold"])
    if art["score_type"] == "probability":
        return float(override)
    q = art["benign_quantiles"]
    return float(np.interp(override * 100, np.arange(len(q)), q))


def load_version(mv: ModelVersion) -> dict:
    key = f"{mv.id}:{mv.decision_threshold}"   # threshold change => reload in every process
    if key in _cache:
        return _cache[key]
    with _lock:
        if key in _cache:
            return _cache[key]
        path = Path(mv.artifact_uri)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != mv.artifact_sha256:
            raise ArtifactIntegrityError(f"sha256 mismatch for {path}")
        art = joblib.load(path)
        art |= {"version": mv.version, "model_version_id": str(mv.id), "model_name": mv.model.name,
                "threshold": effective_threshold(art, mv.decision_threshold)}
        _cache[key] = art
        return art


def production_version(model_id: str) -> ModelVersion | None:
    now = time.monotonic()
    hit = _prod.get(model_id)
    with SessionLocal() as db:
        if hit and now - hit[0] < PROD_TTL:
            mv = db.get(ModelVersion, uuid.UUID(hit[1])) if hit[1] else None
        else:
            mv = db.scalar(select(ModelVersion).where(ModelVersion.model_id == uuid.UUID(model_id),
                                                      ModelVersion.stage == "production"))
            _prod[model_id] = (now, str(mv.id) if mv else None)
        if mv is not None:
            _ = mv.model.name  # load the relationship before the session closes
        return mv


def invalidate(model_id: str | None = None) -> None:
    if model_id:
        _prod.pop(model_id, None)
    else:
        _prod.clear()


def _score_with(art: dict, features: dict) -> dict:
    X = build_frame([features])
    model = art["model"]
    clf = model.named_steps["clf"]
    prep = model.named_steps["prep"]
    if art["score_type"] == "probability":
        s = float(model.predict_proba(X)[:, 1][0])
        confidence = s
    else:
        xt = prep.transform(X)
        s = float(clf.score_samples(xt)[0]) if hasattr(clf, "feature_errors") else float(-clf.score_samples(xt)[0])
        q = art["benign_quantiles"]
        confidence = bisect_left(q, s) / 100.0   # share of normal validation traffic scoring lower
    thr = float(art["threshold"])
    # Local explanation: features furthest from the training distribution (z-score on scaled input).
    xt = prep.transform(X)
    xt = xt.toarray() if hasattr(xt, "toarray") else xt
    names = art["feature_names"]
    order = np.argsort(-np.abs(xt[0]))[:5]
    top = [{"feature": names[i], "z": round(float(xt[0][i]), 2)} for i in order if abs(xt[0][i]) > 1.0]
    return {"score": round(s, 6), "threshold": thr, "is_attack": s >= thr, "confidence": round(min(1.0, confidence), 4),
            "top_features": top, "feature_names": NUMERIC, "score_type": art["score_type"]}


def _score_batch(art: dict, rows: list[dict]) -> list[dict]:
    """Vectorized: one transform + one predict for the whole batch."""
    X = build_frame(rows)
    model = art["model"]
    clf, prep = model.named_steps["clf"], model.named_steps["prep"]
    xt = prep.transform(X)
    if art["score_type"] == "probability":
        scores = clf.predict_proba(xt)[:, 1]
        conf = scores
    else:
        scores = clf.score_samples(xt) if hasattr(clf, "feature_errors") else -clf.score_samples(xt)
        conf = np.searchsorted(np.asarray(art["benign_quantiles"]), scores, side="left") / 100.0
    thr = float(art["threshold"])
    dense = xt.toarray() if hasattr(xt, "toarray") else np.asarray(xt)
    names = art["feature_names"]
    out = []
    for i, sc in enumerate(scores):
        hit = bool(sc >= thr)
        top = []
        if hit:  # explanations only where they'll be shown
            order = np.argsort(-np.abs(dense[i]))[:5]
            top = [{"feature": names[j], "z": round(float(dense[i][j]), 2)} for j in order if abs(dense[i][j]) > 1.0]
        out.append({"score": round(float(sc), 6), "threshold": thr, "is_attack": hit,
                    "confidence": round(float(min(1.0, conf[i])), 4), "top_features": top, "feature_names": NUMERIC,
                    "score_type": art["score_type"]})
    return out


def score_local_batch(model_id: str, rows: list[dict]) -> list[dict] | None:
    mv = production_version(model_id)
    if mv is None or not rows:
        return None
    art = load_version(mv)
    t = time.perf_counter()
    res = _score_batch(art, rows)
    metrics.ML_INFERENCE.labels(art["model_name"]).observe((time.perf_counter() - t) / len(rows))
    meta = {"model": art["model_name"], "version": art["version"], "model_version_id": art["model_version_id"]}
    res = [r | meta for r in res]
    _record_batch_for_monitoring(art["model_version_id"], rows, res)
    return res


def _record_batch_for_monitoring(version_id: str, rows: list[dict], res: list[dict]) -> None:
    try:
        X = build_frame(rows)[NUMERIC]
        pipe = get_redis().pipeline()
        for (_, x), r in zip(X.iterrows(), res):
            pipe.lpush(f"sx:mon:{version_id}", json.dumps({"f": {c: (None if v != v else float(v)) for c, v in x.items()},
                                                           "s": r["score"], "p": int(r["is_attack"])}))
        pipe.ltrim(f"sx:mon:{version_id}", 0, 9999)
        pipe.execute()
    except Exception:
        pass


def score_events(org: str, model_id: str, rows: list[dict]) -> list[dict] | None:
    """Batch entry point for the detection engine. Never raises: ML outage => rules-only detection."""
    url = get_settings().ml_inference_url
    try:
        if url:
            resp = httpx.post(f"{url.rstrip('/')}/internal/ml/score_batch", json={"model_id": model_id, "rows": rows},
                              headers={"X-Internal-Token": hashlib.sha256(
                                  ("internal:" + get_settings().jwt_secret).encode()).hexdigest()[:32]}, timeout=5.0)
            resp.raise_for_status()
            return resp.json().get("results")
        return score_local_batch(model_id, rows)
    except Exception as e:
        metrics.ML_UNAVAILABLE.inc()
        log.warning("ML scoring unavailable (%s); continuing with rule-based detection", type(e).__name__)
        return None


def score_local(model_id: str, features: dict) -> dict | None:
    mv = production_version(model_id)
    if mv is None:
        return None
    art = load_version(mv)
    t = time.perf_counter()
    res = _score_with(art, features)
    metrics.ML_INFERENCE.labels(art["model_name"]).observe(time.perf_counter() - t)
    res |= {"model": art["model_name"], "version": art["version"], "model_version_id": art["model_version_id"]}
    _record_for_monitoring(res["model_version_id"], features, res)
    return res


def _record_for_monitoring(version_id: str, features: dict, res: dict) -> None:
    try:
        r = get_redis()
        X = build_frame([features]).iloc[0]
        row = {c: (None if X[c] != X[c] else float(X[c])) for c in NUMERIC}
        pipe = r.pipeline()
        pipe.lpush(f"sx:mon:{version_id}", json.dumps({"f": row, "s": res["score"], "p": int(res["is_attack"])}))
        pipe.ltrim(f"sx:mon:{version_id}", 0, 9999)
        pipe.execute()
    except Exception:
        pass


def score_event(org: str, model_id: str, features: dict) -> dict | None:
    """Called by the detection engine. Never raises: ML outage => rules-only detection."""
    url = get_settings().ml_inference_url
    try:
        if url:
            resp = httpx.post(f"{url.rstrip('/')}/internal/ml/score", json={"model_id": model_id, "features": features},
                              headers={"X-Internal-Token": hashlib.sha256(
                                  ("internal:" + get_settings().jwt_secret).encode()).hexdigest()[:32]},
                              timeout=2.0)
            resp.raise_for_status()
            return resp.json().get("result")
        return score_local(model_id, features)
    except Exception as e:
        metrics.ML_UNAVAILABLE.inc()
        log.warning("ML scoring unavailable (%s); continuing with rule-based detection", type(e).__name__)
        return None


def model_ids_by_name(org_id: uuid.UUID) -> dict[str, str]:
    with SessionLocal() as db:
        return {m.name: str(m.id) for m in db.scalars(select(DetectionModel).where(
            DetectionModel.organization_id == org_id))}
