# Model evaluation report — dataset `synthetic`

> **Read this first.** These numbers come from the synthetic generator (`dataset-documentation.md`),
> evaluated on 13 held-out hosts that no model saw in training. Synthetic attacks are cleaner than
> real ones, so the supervised scores (F1 ≥ 0.996) **overstate** what to expect on a real network.
> The Isolation Forest row is the more realistic signal of how hard this is. The version approved
> for production in the demo org is `network-xgboost v1` (approval note recorded in the registry).
> Reproduce: `python -m app.ml.train --org demo --dataset synthetic --report docs/model-evaluation-report.md`.

Generated 2026-12-16T06:57:53Z. Split by host (no host appears in two splits):

| split | rows | hosts | attack rows |
|---|---|---|---|
| train | 54610 | 34 | 10921 |
| val | 20232 | 13 | 4569 |
| test | 15748 | 13 | 5884 |

## Test-set results (held-out hosts)

| model | precision | recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | threshold rule |
|---|---|---|---|---|---|---|---|---|
| network-isolation-forest | 0.946 | 0.633 | 0.759 | 0.969 | 0.899 | 0.022 | 0.367 | 1% FPR on validation benign |
| network-random-forest | 0.997 | 1.000 | 0.998 | 1.000 | 1.000 | 0.002 | 0.000 | max F1 on validation |
| network-xgboost | 0.993 | 1.000 | 0.996 | 1.000 | 1.000 | 0.004 | 0.000 | max F1 on validation |
| network-autoencoder | 0.967 | 0.999 | 0.982 | 1.000 | 0.999 | 0.020 | 0.001 | 1% FPR on validation benign |

## Confusion matrices (test)

**network-isolation-forest** — TN 9651 · FP 213 · FN 2159 · TP 3725

**network-random-forest** — TN 9846 · FP 18 · FN 2 · TP 5882

**network-xgboost** — TN 9824 · FP 40 · FN 2 · TP 5882

**network-autoencoder** — TN 9662 · FP 202 · FN 8 · TP 5876

## Recall by attack type (test)

| model | brute_force | dos | exfiltration | port_scan | benign FPR |
|---|---|---|---|---|---|
| network-isolation-forest | 0.018 | 0.645 | 1.000 | 0.958 | 0.022 |
| network-random-forest | 1.000 | 1.000 | 0.600 | 1.000 | 0.002 |
| network-xgboost | 0.997 | 1.000 | 0.800 | 1.000 | 0.004 |
| network-autoencoder | 0.979 | 1.000 | 1.000 | 1.000 | 0.020 |

## Tuning

- **network-isolation-forest**: `{"n_estimators": 300, "max_samples": 512}` (train 2.9s, inference 0.0527 ms/row in batch)
- **network-random-forest**: `{"n_estimators": 200, "min_samples_leaf": 1, "max_features": "sqrt", "max_depth": 14}` (train 48.09s, inference 0.0482 ms/row in batch)
- **network-xgboost**: `{"subsample": 0.8, "n_estimators": 150, "max_depth": 6, "learning_rate": 0.05, "colsample_bytree": 0.7}` (train 10.24s, inference 0.0061 ms/row in batch)
- **network-autoencoder**: `null` (train 38.91s, inference 0.0054 ms/row in batch)

## Limitations

- Benchmark and synthetic results do not transfer directly to a real network: traffic mix, base rates and attacker behavior differ. Expect a higher false-positive rate in production.
- At realistic base rates (attacks ≪ 1% of flows) even a 1% FPR produces many false alerts; SENTINELX therefore raises ML findings as alerts with explanations for analyst review, never as automatic verdicts.
- Models score individual flows with 60 s per-source context; slow attacks spread over hours are better caught by threshold/UEBA rules.
- A model version stays a *candidate* until an administrator approves it.