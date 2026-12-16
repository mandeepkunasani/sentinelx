# Dataset documentation

## 1. Synthetic flows (`app/ml/synthetic.py`), used for the shipped models and all tests

Generates a time-ordered stream of Zeek-conn-like flows. All addresses are private (RFC 1918) or
documentation ranges (RFC 5737); nothing is sent anywhere.

| Population | Hosts (default) | Behavior |
|---|---|---|
| Benign clients | 40 | Poisson connection rate 0.03–0.4/s; HTTPS/HTTP/DNS/SSH/SMB/RDP/DB mix; 4 % random failures |
| Benign monitoring | 2 | Authorized health checks across many ports (**hard negatives**: scan-like) |
| Benign backup | 2 | Very large outbound transfers (**hard negatives**: exfiltration-like volume) |
| Port scan | 4 | 150–900 ports at 20/s; one host scans slowly at 1 port per 4 s (**hard positive**) |
| DoS-like flood | 4 | 3–6k connections to one web server in 1–4 minutes, mostly half-open |
| Brute-force-like | 4 | Repeated SSH/RDP sessions; one host every ~10 s (**hard positive**) |
| Exfiltration-like | 4 | 5–25 very large uploads to external addresses |

The default run (seed 42 split, generator seed 7) has 90,590 flows, 23.6 % attack, 60 hosts.
Labels are exact by construction. That is both why the dataset is useful (controlled experiments)
and why it is easier than reality.

The demo simulator (`app/demo.py`) reuses this generator plus scripted authentication, Windows,
web, IDS and application scenarios, and labels everything `origin=synthetic`, which the UI shows.

## 2. Public datasets (loaders included; download separately)

| Dataset | Loader | Notes |
|---|---|---|
| UNSW-NB15 (UNSW Canberra Cyber) | `load_unsw` | Raw CSVs without header or the train/test sets with header. `state` mapped to Zeek-like states. `ct_*` features count over the last 100 connections, **not** 60 s, so they are deliberately *not* mapped onto our window features. |
| CIC-IDS2017 / CSE-CIC-IDS2018 (Canadian Institute for Cybersecurity) | `load_cicids` | CICFlowMeter CSVs; flow duration is in µs. No connection state, and source IPs are missing in some releases, so window features stay NaN and are imputed rather than fabricated (tested). |

```bash
mkdir -p backend/model_store/datasets && cp ~/Downloads/UNSW-NB15_*.csv backend/model_store/datasets/
cd backend && python -m app.ml.train --org demo --dataset unsw-nb15 --path model_store/datasets/UNSW-NB15_1.csv
```

**Not run in this build:** the sandbox it was built in cannot download these datasets, so no
benchmark-dataset metrics are claimed. The loaders are unit-tested on files with the real column
layout.

## 3. Why benchmark performance ≠ real-world detection

* **Base rate.** These datasets are 10–40 % attack; real networks are far below 0.1 %. With a 1 %
  FPR on 1 M benign flows/day, that's 10,000 false flows/day. Per-flow precision collapses even
  when recall is high, which is why SENTINELX aggregates (per-entity alerts, cooldowns, merging)
  and keeps humans in the loop.
* **Artifacts.** Known issues in CIC-IDS2017 (mislabelled flows, CICFlowMeter quirks) and
  simulation fingerprints (fixed TTLs, uniform tool behavior) let models learn the lab rather than
  the attack.
* **Distribution shift.** A different network, application mix, time of day or encrypted-protocol
  mix shifts features. PSI drift monitoring exists for this reason.
* **Attack novelty.** Supervised models recognize attack families they were trained on. The
  anomaly models generalize better but cost more false positives (FPR 2 % vs 0.2–0.4 % here).
* **Host-level split.** Most published results split randomly by *row*, which leaks host identity.
  The host-level split used here is stricter and gives lower but more honest numbers.
