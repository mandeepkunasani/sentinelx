"""Model monitoring (Phase 17): feature drift (PSI), prediction distribution, alerting.
Runs from the scheduler worker; results are stored as model_monitoring_snapshots.
PSI < 0.1 stable · 0.1-0.25 moderate · > 0.25 significant drift (notify; never auto-retrain)."""
import json
from datetime import datetime, timedelta, timezone

import numpy as np
from sqlalchemy import select

from app.core.db import SessionLocal
from app.core.deps import get_redis
from app.ml.features import psi
from app.models import ModelMonitoringSnapshot, ModelVersion

DRIFT_PSI = 0.25
MIN_SAMPLES = 200


def snapshot(mv: ModelVersion, samples: list[dict]) -> dict | None:
    if len(samples) < MIN_SAMPLES:
        return None
    ref = (mv.feature_schema or {}).get("reference", {})
    feature_psi = {}
    for feat, r in ref.items():
        vals = np.array([s["f"].get(feat) for s in samples if s["f"].get(feat) is not None], dtype=float)
        if len(vals) < MIN_SAMPLES // 2:
            continue
        edges = np.array(r["edges"])
        counts, _ = np.histogram(np.clip(vals, edges[0], edges[-1]), bins=edges)
        feature_psi[feat] = round(psi(r["props"], (counts / counts.sum()).tolist()), 4)
    scores = np.array([s["s"] for s in samples], dtype=float)
    hist, edges = np.histogram(scores, bins=10)
    return {"n": len(samples), "positive_rate": float(np.mean([s["p"] for s in samples])),
            "feature_psi": feature_psi, "max_psi": max(feature_psi.values(), default=0.0),
            "score_histogram": [{"lo": float(edges[i]), "hi": float(edges[i + 1]), "n": int(hist[i])}
                                for i in range(len(hist))]}


def run_monitoring() -> list[dict]:
    r = get_redis()
    out = []
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        for mv in db.scalars(select(ModelVersion).where(ModelVersion.stage == "production")):
            raw = r.lrange(f"sx:mon:{mv.id}", 0, 9999)
            snap = snapshot(mv, [json.loads(x) for x in raw])
            if not snap:
                continue
            drift = snap["max_psi"] > DRIFT_PSI
            db.add(ModelMonitoringSnapshot(model_version_id=mv.id, window_start=now - timedelta(hours=1),
                                           window_end=now, n_predictions=snap["n"],
                                           positive_rate=snap["positive_rate"], max_psi=snap["max_psi"],
                                           feature_psi=snap["feature_psi"], score_histogram=snap["score_histogram"],
                                           drift_detected=drift))
            baseline_pos = (mv.metrics.get("validation") or {}).get("support", {})
            if drift:
                from app.services.notifications import notify_policy
                worst = sorted(snap["feature_psi"].items(), key=lambda kv: -kv[1])[:3]
                notify_policy(db, mv.model.organization_id, "model.monitoring", "medium",
                              f"Drift on {mv.model.name} v{mv.version}",
                              f"max PSI {snap['max_psi']:.2f}; top features {worst}. Review before trusting scores; "
                              "retraining requires validation and approval.",
                              f"/models/{mv.model_id}", f"drift:{mv.id}:{now:%Y%m%d%H}")
            r.ltrim(f"sx:mon:{mv.id}", 0, 999)  # keep a tail for continuity
            out.append({"model_version_id": str(mv.id), "drift": drift, **snap, "baseline_support": baseline_pos})
        db.commit()
    return out
