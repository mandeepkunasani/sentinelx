"""Training pipeline (Phase 7): python -m app.ml.train --org <slug> [--dataset synthetic] [--path f.csv ...]

Leakage controls
  * Split by *host* (group): every flow of a given source IP is in exactly one of train/val/test,
    and each attack type is represented in each split. A model can't score well by recognizing a
    host it already saw.
  * All preprocessing (imputer, scaler, one-hot) is fit on the training split only, inside an
    sklearn Pipeline; validation/test are only transformed.
  * Identifiers (IPs, ports as raw numbers, timestamps, uids) are never features.
  * Hyper-parameters are tuned with GroupKFold CV on the training split only; decision thresholds
    are chosen on the validation split; the test split is touched once, for the final report.

Outputs: candidate ModelVersion rows (never production: approval is a separate, human step),
artifacts with sha256, an evaluation report (JSON + Markdown), optional MLflow run.
"""
import argparse
import hashlib
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score, precision_recall_curve,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupKFold, RandomizedSearchCV
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sqlalchemy import select
from xgboost import XGBClassifier

from app.core.config import get_settings
from app.core.db import SessionLocal
from app.ml.datasets import load
from app.ml.features import CATEGORICAL, FEATURES, NUMERIC, build_frame, reference_histograms
from app.models import DetectionModel, ModelVersion, Organization

log = logging.getLogger("sentinelx.ml")

MODEL_SPECS = {
    "network-isolation-forest": ("isolation_forest", "anomaly"),
    "network-random-forest": ("random_forest", "classification"),
    "network-xgboost": ("xgboost", "classification"),
    "network-autoencoder": ("autoencoder", "anomaly"),
}


def preprocessor() -> ColumnTransformer:
    num = Pipeline([("impute", SimpleImputer(strategy="median", add_indicator=True)), ("scale", StandardScaler())])
    cat = Pipeline([("impute", SimpleImputer(strategy="constant", fill_value="unknown")),
                    ("onehot", OneHotEncoder(handle_unknown="ignore", min_frequency=20))])
    return ColumnTransformer([("num", num, NUMERIC), ("cat", cat, CATEGORICAL)], verbose_feature_names_out=False)


# ---------------------------------------------------------------- split
def group_split(df: pd.DataFrame, seed: int = 42, fractions=(0.6, 0.2, 0.2)) -> dict[str, np.ndarray]:
    """Assign whole hosts to train/val/test, stratified by each host's dominant label."""
    rng = np.random.default_rng(seed)
    host_type = df.groupby("group")["attack_type"].agg(lambda s: s.value_counts().index[0])
    assign: dict[str, str] = {}
    for _t, hosts in host_type.groupby(host_type):
        hs = rng.permutation(hosts.index.to_numpy())
        n = len(hs)
        if n >= 3:
            n_tr = max(1, int(round(n * fractions[0])))
            n_va = max(1, int(round(n * fractions[1])))
            n_tr = min(n_tr, n - 2)
        else:
            n_tr, n_va = (1, 0) if n == 1 else (1, 0)
        for i, h in enumerate(hs):
            assign[h] = "train" if i < n_tr else "val" if i < n_tr + n_va else "test"
    split = df["group"].map(assign)
    return {k: np.flatnonzero(split.to_numpy() == k) for k in ("train", "val", "test")}


# ---------------------------------------------------------------- metrics
def evaluate(y: np.ndarray, scores: np.ndarray, threshold: float, attack_type: pd.Series) -> dict:
    pred = (scores >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    per_type = {}
    for t in sorted(attack_type.unique()):
        m = (attack_type == t).to_numpy()
        if t == "benign":
            per_type[t] = {"n": int(m.sum()), "false_positive_rate": float(pred[m].mean()) if m.any() else None}
        else:
            per_type[t] = {"n": int(m.sum()), "recall": float(pred[m].mean()) if m.any() else None}
    both = len(np.unique(y)) == 2
    return {"precision": float(precision_score(y, pred, zero_division=0)),
            "recall": float(recall_score(y, pred, zero_division=0)),
            "f1": float(f1_score(y, pred, zero_division=0)),
            "roc_auc": float(roc_auc_score(y, scores)) if both else None,
            "pr_auc": float(average_precision_score(y, scores)) if both else None,
            "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
            "false_negative_rate": float(fn / (fn + tp)) if fn + tp else None,
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
            "support": {"benign": int((y == 0).sum()), "attack": int((y == 1).sum())},
            "threshold": float(threshold), "per_attack_type": per_type}


def f1_threshold(y: np.ndarray, scores: np.ndarray) -> float:
    p, r, t = precision_recall_curve(y, scores)
    f1 = 2 * p * r / np.clip(p + r, 1e-12, None)
    i = int(np.nanargmax(f1[:-1])) if len(t) else 0
    return float(t[i]) if len(t) else 0.5


def fpr_threshold(benign_scores: np.ndarray, target_fpr: float) -> float:
    return float(np.quantile(benign_scores, 1 - target_fpr))


# ---------------------------------------------------------------- training
def train_all(df: pd.DataFrame, dataset: str, seed: int = 42, target_fpr: float = 0.01, n_iter: int = 6,
              models: list[str] | None = None) -> list[dict]:
    t0 = time.time()
    X_all = build_frame(df)
    y_all = df["label"].to_numpy().astype(int)
    idx = group_split(df, seed)
    Xtr, Xva, Xte = (X_all.iloc[idx[k]] for k in ("train", "val", "test"))
    ytr, yva, yte = (y_all[idx[k]] for k in ("train", "val", "test"))
    att_te = df["attack_type"].iloc[idx["test"]].reset_index(drop=True)
    groups_tr = df["group"].iloc[idx["train"]].to_numpy()
    ref = reference_histograms(Xtr)
    split_info = {k: {"rows": int(len(v)), "hosts": int(df["group"].iloc[v].nunique()),
                      "attack_rows": int(y_all[v].sum())} for k, v in idx.items()}
    overlap = set(df["group"].iloc[idx["train"]]) & set(df["group"].iloc[idx["test"]])
    assert not overlap, "host leakage between train and test"
    results = []
    wanted = models or list(MODEL_SPECS)

    for name in wanted:
        algo, task = MODEL_SPECS[name]
        m0 = time.time()
        cv_info: dict = {}
        if algo in ("random_forest", "xgboost"):
            if algo == "random_forest":
                est = RandomForestClassifier(n_jobs=2, random_state=seed, class_weight="balanced_subsample")
                grid = {"clf__n_estimators": [100, 200], "clf__max_depth": [8, 14, None],
                        "clf__min_samples_leaf": [1, 3, 10], "clf__max_features": ["sqrt", 0.5]}
            else:
                pos = max(1, int(ytr.sum()))
                est = XGBClassifier(n_jobs=2, random_state=seed, tree_method="hist", eval_metric="logloss",
                                    scale_pos_weight=(len(ytr) - pos) / pos)
                grid = {"clf__n_estimators": [150, 300], "clf__max_depth": [4, 6, 8],
                        "clf__learning_rate": [0.05, 0.1, 0.2], "clf__subsample": [0.8, 1.0],
                        "clf__colsample_bytree": [0.7, 1.0]}
            pipe = Pipeline([("prep", preprocessor()), ("clf", est)])
            search = RandomizedSearchCV(pipe, grid, n_iter=n_iter, scoring="f1", cv=GroupKFold(n_splits=3),
                                        random_state=seed, n_jobs=1, refit=True)
            search.fit(Xtr, ytr, groups=groups_tr)
            model = search.best_estimator_
            cv_info = {"cv": "GroupKFold(3) on training hosts", "scoring": "f1",
                       "best_cv_f1": float(search.best_score_),
                       "best_params": {k.replace("clf__", ""): v for k, v in search.best_params_.items()},
                       "cv_f1_mean_by_candidate": [float(x) for x in search.cv_results_["mean_test_score"]]}
            score_fn = lambda X, m=model: m.predict_proba(X)[:, 1]  # noqa: E731
            thr = f1_threshold(yva, score_fn(Xva))
            score_type = "probability"
        elif algo == "isolation_forest":
            benign = Xtr[ytr == 0]
            best = None
            for n_est, max_s in ((200, 256), (300, 512)):
                cand = Pipeline([("prep", preprocessor()),
                                 ("clf", IsolationForest(n_estimators=n_est, max_samples=max_s, random_state=seed,
                                                         n_jobs=2))]).fit(benign)
                s = -cand.score_samples(Xva)
                auc = roc_auc_score(yva, s) if len(np.unique(yva)) == 2 else 0
                if best is None or auc > best[0]:
                    best = (auc, cand, {"n_estimators": n_est, "max_samples": max_s})
            model = best[1]
            cv_info = {"selection": "validation ROC-AUC (labels used only for model selection)",
                       "val_roc_auc": float(best[0]), "best_params": best[2], "trained_on": "benign training rows"}
            score_fn = lambda X, m=model: -m.score_samples(X)  # noqa: E731
            thr = fpr_threshold(score_fn(Xva[yva == 0]), target_fpr)
            score_type = "anomaly"
        else:
            from app.ml.autoencoder import AutoencoderDetector
            prep = preprocessor().fit(Xtr[ytr == 0])
            ae = AutoencoderDetector(seed=seed).fit(prep.transform(Xtr[ytr == 0]), prep.transform(Xva[yva == 0]))
            model = Pipeline([("prep", prep), ("clf", ae)])
            cv_info = {"trained_on": "benign training rows", "epochs_run": len(ae.history),
                       "val_benign_mse_by_epoch": [round(v, 5) for v in ae.history], "early_stopping": "patience 4"}
            score_fn = lambda X, m=model: m.named_steps["clf"].score_samples(m.named_steps["prep"].transform(X))  # noqa
            thr = fpr_threshold(score_fn(Xva[yva == 0]), target_fpr)
            score_type = "anomaly"

        val_benign = score_fn(Xva[yva == 0])
        test_scores = score_fn(Xte)
        t_inf = time.perf_counter()
        score_fn(Xte.iloc[:1000])
        inf_ms = (time.perf_counter() - t_inf) / min(1000, len(Xte)) * 1000
        metrics = evaluate(yte, test_scores, thr, att_te)
        metrics |= {"validation": evaluate(yva, score_fn(Xva), thr,
                                           df["attack_type"].iloc[idx["val"]].reset_index(drop=True)),
                    "train_seconds": round(time.time() - m0, 2), "inference_ms_per_row_batch": round(inf_ms, 4),
                    "tuning": cv_info, "threshold_rule": "max F1 on validation" if score_type == "probability"
                    else f"{target_fpr:.0%} FPR on validation benign"}
        importances = None
        clf = model.named_steps["clf"]
        names = list(model.named_steps["prep"].get_feature_names_out())
        if hasattr(clf, "feature_importances_"):
            imp = clf.feature_importances_
            importances = sorted(zip(names, map(float, imp)), key=lambda x: -x[1])[:15]
        results.append({
            "name": name, "algorithm": algo, "task": task, "model": model, "threshold": float(thr),
            "score_type": score_type, "metrics": metrics, "feature_importances": importances,
            "benign_quantiles": np.quantile(val_benign, np.linspace(0, 1, 101)).tolist(),
            "reference": ref, "split": split_info, "dataset": dataset, "feature_names": names})
        log.info("%s f1=%.3f recall=%.3f fpr=%.4f", name, metrics["f1"], metrics["recall"],
                 metrics["false_positive_rate"] or 0)
    log.info("trained %d models in %.1fs", len(results), time.time() - t0)
    return results


# ---------------------------------------------------------------- persistence / registry
def save_artifact(res: dict, org_slug: str, version: int) -> tuple[str, str]:
    d = Path(get_settings().model_dir) / org_slug / res["name"] / f"v{version}"
    d.mkdir(parents=True, exist_ok=True)
    path = d / "model.joblib"
    joblib.dump({"name": res["name"], "algorithm": res["algorithm"], "model": res["model"],
                 "threshold": res["threshold"], "score_type": res["score_type"],
                 "benign_quantiles": res["benign_quantiles"], "reference": res["reference"],
                 "features": FEATURES, "feature_names": res["feature_names"],
                 "feature_importances": res["feature_importances"]}, path)
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    (d / "evaluation.json").write_text(json.dumps(res["metrics"] | {"split": res["split"]}, indent=2))
    return str(path.resolve()), sha


def log_mlflow(res: dict, artifact: str) -> str | None:
    uri = get_settings().mlflow_tracking_uri
    if not uri:
        return None
    try:
        import mlflow
        mlflow.set_tracking_uri(uri)
        mlflow.set_experiment("sentinelx-network-detection")
        with mlflow.start_run(run_name=f"{res['name']}-{res['dataset']}") as run:
            mlflow.log_params({"algorithm": res["algorithm"], "dataset": res["dataset"],
                               "threshold": round(res["threshold"], 6),
                               **{f"hp_{k}": v for k, v in (res["metrics"]["tuning"].get("best_params") or {}).items()}})
            mlflow.log_metrics({k: v for k, v in res["metrics"].items() if isinstance(v, float)})
            mlflow.log_artifact(artifact)
            return run.info.run_id
    except Exception:
        log.exception("MLflow logging failed (training result is still registered)")
        return None


def register(org_slug: str, results: list[dict]) -> list[dict]:
    out = []
    with SessionLocal() as db:
        org = db.scalar(select(Organization).where(Organization.slug == org_slug))
        if not org:
            raise SystemExit(f"organization {org_slug!r} not found")
        for res in results:
            dm = db.scalar(select(DetectionModel).where(DetectionModel.organization_id == org.id,
                                                        DetectionModel.name == res["name"]))
            if dm is None:
                dm = DetectionModel(organization_id=org.id, name=res["name"], algorithm=res["algorithm"],
                                    task=res["task"], description=f"{res['algorithm']} on network flow features")
                db.add(dm)
                db.flush()
            version = (max((v.version for v in dm.versions), default=0)) + 1
            path, sha = save_artifact(res, org_slug, version)
            run_id = log_mlflow(res, path)
            mv = ModelVersion(model_id=dm.id, version=version, mlflow_run_id=run_id, artifact_uri=path,
                              artifact_sha256=sha, training_dataset=res["dataset"],
                              feature_schema={"features": FEATURES, "numeric": NUMERIC, "categorical": CATEGORICAL,
                                              "reference": res["reference"], "split": res["split"]},
                              metrics=json.loads(json.dumps(res["metrics"] | {
                                  "feature_importances": res["feature_importances"],
                                  "evaluated_at": datetime.now(timezone.utc).isoformat()})),
                              decision_threshold=None)
            db.add(mv)
            db.flush()
            out.append({"model": res["name"], "version": version, "id": str(mv.id), "f1": res["metrics"]["f1"],
                        "precision": res["metrics"]["precision"], "recall": res["metrics"]["recall"],
                        "fpr": res["metrics"]["false_positive_rate"], "roc_auc": res["metrics"]["roc_auc"]})
        db.commit()
    return out


def markdown_report(results: list[dict], dataset: str) -> str:
    r0 = results[0]
    lines = [f"# Model evaluation report — dataset `{dataset}`", "",
             f"Generated {datetime.now(timezone.utc).isoformat()[:19]}Z. Split by host (no host appears in two splits):",
             "", "| split | rows | hosts | attack rows |", "|---|---|---|---|"]
    lines += [f"| {k} | {v['rows']} | {v['hosts']} | {v['attack_rows']} |" for k, v in r0["split"].items()]
    lines += ["", "## Test-set results (held-out hosts)", "",
              "| model | precision | recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | threshold rule |",
              "|---|---|---|---|---|---|---|---|---|"]
    f = lambda x: "—" if x is None else f"{x:.3f}"  # noqa: E731
    for r in results:
        m = r["metrics"]
        lines.append(f"| {r['name']} | {f(m['precision'])} | {f(m['recall'])} | {f(m['f1'])} | {f(m['roc_auc'])} | "
                     f"{f(m['pr_auc'])} | {f(m['false_positive_rate'])} | {f(m['false_negative_rate'])} | "
                     f"{m['threshold_rule']} |")
    lines += ["", "## Confusion matrices (test)", ""]
    for r in results:
        c = r["metrics"]["confusion_matrix"]
        lines += [f"**{r['name']}** — TN {c['tn']} · FP {c['fp']} · FN {c['fn']} · TP {c['tp']}", ""]
    lines += ["## Recall by attack type (test)", "", "| model | " + " | ".join(
        t for t in r0["metrics"]["per_attack_type"] if t != "benign") + " | benign FPR |",
              "|---|" + "---|" * len(r0["metrics"]["per_attack_type"])]
    for r in results:
        pt = r["metrics"]["per_attack_type"]
        lines.append(f"| {r['name']} | " + " | ".join(f(v.get("recall")) for k, v in pt.items() if k != "benign")
                     + f" | {f(pt.get('benign', {}).get('false_positive_rate'))} |")
    lines += ["", "## Tuning", ""]
    for r in results:
        lines.append(f"- **{r['name']}**: `{json.dumps(r['metrics']['tuning'].get('best_params'))}` "
                     f"(train {r['metrics']['train_seconds']}s, inference "
                     f"{r['metrics']['inference_ms_per_row_batch']} ms/row in batch)")
    lines += ["", "## Limitations", "",
              "- Benchmark and synthetic results do not transfer directly to a real network: traffic mix, "
              "base rates and attacker behavior differ. Expect a higher false-positive rate in production.",
              "- At realistic base rates (attacks ≪ 1% of flows) even a 1% FPR produces many false alerts; "
              "SENTINELX therefore raises ML findings as alerts with explanations for analyst review, never "
              "as automatic verdicts.",
              "- Models score individual flows with 60 s per-source context; slow attacks spread over hours "
              "are better caught by threshold/UEBA rules.",
              "- A model version stays a *candidate* until an administrator approves it."]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Train SENTINELX detection models")
    ap.add_argument("--org", required=True, help="organization slug to register models for")
    ap.add_argument("--dataset", default="synthetic",
                    choices=["synthetic", "unsw-nb15", "cic-ids2017", "cse-cic-ids2018"])
    ap.add_argument("--path", nargs="*", help="dataset CSV path(s)")
    ap.add_argument("--models", nargs="*", choices=list(MODEL_SPECS))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--target-fpr", type=float, default=0.01)
    ap.add_argument("--report", default=None, help="write Markdown report here")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    df = load(a.dataset, a.path)
    log.info("dataset %s: %d rows, %.1f%% attack, %d hosts", a.dataset, len(df), 100 * df["label"].mean(),
             df["group"].nunique())
    results = train_all(df, a.dataset, a.seed, a.target_fpr, models=a.models)
    for r in register(a.org, results):
        print(json.dumps(r))
    report = markdown_report(results, a.dataset)
    if a.report:
        Path(a.report).write_text(report)
    print(report)
    return results


if __name__ == "__main__":
    main()
