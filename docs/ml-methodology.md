# ML methodology

Code: `backend/app/ml/` (features, synthetic, datasets, autoencoder, train, inference, monitoring, api).

## Problem framing

Per-flow detection on network *metadata* (Zeek/NetFlow/Suricata flow records): no payloads.
Each flow is scored with 60-second per-source context. Two families:

| Model | Type | Trained on | Score | Threshold |
|---|---|---|---|---|
| Isolation Forest | unsupervised anomaly | benign training flows | −score_samples | 99th percentile of benign validation scores (1 % FPR target) |
| Autoencoder (PyTorch, 32→8→32) | unsupervised anomaly | benign training flows | mean squared reconstruction error | same |
| Random Forest | supervised binary | labelled training flows | P(attack) | max F1 on validation |
| XGBoost | supervised binary | labelled training flows | P(attack) | max F1 on validation |

The optional sequence model from the spec is not implemented (see Limitations).

## Features (`features.py`)

| Group | Features |
|---|---|
| Flow | duration, bytes out/in, packets out/in, log bytes, bytes per packet, log in/out ratio |
| 60 s per-source window | connection count, distinct destination ports, distinct destination hosts, failure ratio |
| Categorical (one-hot) | transport, connection-state class, destination-port class (ssh/http/https/rdp/smb/dns/db/…) |

**Never features:** IP addresses, raw port numbers, timestamps, uids. These would let a model
memorize hosts or capture times instead of behavior.

**Training/serving parity:** window features come from `WindowAggregator` offline and from Redis
sorted sets in production. A test (`test_window_aggregator_matches_redis_semantics`) runs the
same 80 flows through both and asserts identical features.

## Data pipeline and leakage controls

1. **Missing values:** median imputation plus missing-indicator columns (numeric), and a constant
   "unknown" (categorical).
2. **Scaling:** StandardScaler.
3. **Split by host (group):** 60/20/20 train/validation/test *by source host*, stratified by each
   host's dominant label, so every attack type appears in each split. A host is in exactly one
   split, which is asserted at train time.
4. **Preprocessing is fit on training rows only**, inside an sklearn `Pipeline`.
5. **Hyper-parameter tuning:** `RandomizedSearchCV` with `GroupKFold(3)` over *training hosts*,
   scored on F1 (RF: trees/depth/leaf/max_features; XGB: rounds/depth/learning rate/subsample/colsample).
   Isolation Forest picks between two configurations on validation ROC-AUC. The autoencoder uses
   early stopping on benign validation error (patience 4).
6. **Thresholds** are chosen on the validation split. The **test split is used once**, for the
   final report.
7. **Class imbalance:** `class_weight=balanced_subsample` (RF), `scale_pos_weight` (XGB).

## Evaluation

Precision, recall, F1, ROC-AUC, PR-AUC, FPR, FNR and the confusion matrix on held-out test hosts,
plus recall per attack type and the benign FPR. Results for the shipped synthetic run are in
`model-evaluation-report.md`.

## Registry, approval and serving

* Each training run registers **candidate** versions (`model_versions`), saves a joblib artifact
  with its **sha256**, stores metrics, the feature schema and training reference histograms,
  and logs to MLflow when `SENTINELX_MLFLOW_TRACKING_URI` is set.
* `POST /models/versions/{id}/validate` checks that the artifact hash matches, that it loads and
  scores, and that held-out recall/FPR meet the bar. Passing moves it to **validated**.
* `POST /models/versions/{id}/approve` (human, with a note, audited) moves it to **production**
  and archives the previous one. A DB constraint makes production impossible without
  `approved_by`/`approved_at`, and a partial unique index allows one production version per model.
* `POST /models/{id}/rollback` moves a previously approved or validated version back to production.
* Inference loads only production versions, **re-verifies sha256 before unpickling**, caches per
  (version, threshold), and scores whole batches in one call.
* Decision-threshold overrides: a probability for classifiers, or a benign percentile for anomaly
  models.
* **Nothing retrains or deploys automatically.** Training only ever creates candidates.

## Monitoring (`monitoring.py`)

Production scoring samples (features, score, prediction) go to a capped Redis list. The hourly job
computes, per numeric feature, the **PSI** against the training reference histogram, plus the
positive-prediction rate and the score histogram. Snapshots are stored, and max PSI > 0.25 sends a
`model.monitoring` notification. The response is human review, not automatic retraining.

## Limitations

* The supervised models score near-perfectly on synthetic data (F1 ≥ 0.996) because the synthetic
  attacks are cleaner than real ones. Isolation Forest is the realistic counterpoint: F1 0.76, and
  it misses 98 % of brute-force flows, which look like normal SSH sessions individually. See
  `dataset-documentation.md` for why benchmark numbers overstate real performance.
* Single-flow scoring with 60-second context misses low-and-slow activity; threshold and UEBA rules
  cover longer horizons.
* Probabilities are not calibrated to production base rates.
* There is no sequence model (LSTM/Transformer over per-host event sequences). It would be the
  next addition, behind the same registry and approval gates.
