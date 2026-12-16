"""Phase 7 + 17: training without leakage, registry, approval gate, inference in the detection path,
rollback, artifact integrity, feature parity between offline and live windows."""
import pandas as pd
import pytest

from app.ml.datasets import load_synthetic
from app.ml.features import WindowAggregator, build_frame
from app.ml.train import group_split, register, train_all


@pytest.fixture(scope="module")
def small_df():
    return load_synthetic(seed=3, n_clients=12, n_monitors=1, n_backup=1, attackers_per_type=3, duration_s=1800)


def test_group_split_has_no_host_leakage(small_df):
    idx = group_split(small_df)
    hosts = {k: set(small_df["group"].iloc[v]) for k, v in idx.items()}
    assert not (hosts["train"] & hosts["test"]) and not (hosts["train"] & hosts["val"])
    for k in ("train", "test"):
        assert set(small_df["attack_type"].iloc[idx[k]]) >= {"benign", "port_scan", "dos", "brute_force"}


def test_features_exclude_identifiers(small_df):
    X = build_frame(small_df.head(50))
    assert not {"src_ip", "dst_ip", "ts", "dst_port", "group", "label", "attack_type"} & set(X.columns)


def test_window_aggregator_matches_redis_semantics(ctx):
    """Same flows through the offline aggregator and the live Redis windows -> same features."""
    import uuid
    from datetime import datetime, timezone

    from app.core.deps import get_redis
    from app.services.detection import network_aggregates
    org, agg, r = str(uuid.uuid4()), WindowAggregator(), get_redis()
    base = datetime.now(timezone.utc).timestamp() - 300
    for i in range(80):
        t = base + i * 1.5
        flow = {"id": f"e{i}", "src_ip": "10.0.0.1", "dst_ip": f"10.0.0.{i % 7}",
                "event_time": datetime.fromtimestamp(t, timezone.utc).isoformat(),
                "network": {"dst_port": 20 + i % 13, "conn_state": "REJ" if i % 3 == 0 else "SF"}}
        live = network_aggregates(r, org, flow)
        off = agg.add("10.0.0.1", t, flow["dst_ip"], flow["network"]["dst_port"], flow["network"]["conn_state"])
        assert live == off, (i, live, off)


def test_train_register_validate_approve_detect_rollback(ctx, small_df):
    results = train_all(small_df, "synthetic", n_iter=2, models=["network-isolation-forest", "network-xgboost"])
    for r in results:
        m = r["metrics"]
        for k in ("precision", "recall", "f1", "roc_auc", "false_positive_rate", "false_negative_rate"):
            assert m[k] is not None and 0 <= m[k] <= 1
        assert set(m["confusion_matrix"]) == {"tn", "fp", "fn", "tp"}
    reg = register(ctx.slug, results)
    assert {x["model"] for x in reg} == {"network-isolation-forest", "network-xgboost"}

    models = {m["name"]: m for m in ctx.c.get("/api/v1/models", headers=ctx.h()).json()}
    xgb = models["network-xgboost"]
    v1 = xgb["versions"][0]
    assert v1["stage"] == "candidate" and xgb["production_version"] is None
    # Approval gate: candidate can't be approved; validation first.
    h = ctx.h("security_admin")
    assert ctx.c.post(f"/api/v1/models/versions/{v1['id']}/approve", headers=h,
                      json={"note": "ship it"}).status_code == 409
    assert ctx.c.post(f"/api/v1/models/versions/{v1['id']}/validate", headers=ctx.h("soc_analyst"),
                      json={}).status_code == 403
    val = ctx.c.post(f"/api/v1/models/versions/{v1['id']}/validate", headers=h, json={}).json()
    assert val["passed"] and val["stage"] == "validated", val
    ap = ctx.c.post(f"/api/v1/models/versions/{v1['id']}/approve", headers=h, json={"note": "Reviewed eval report"})
    assert ap.status_code == 200 and ap.json()["production_version"] == 1

    # The ML rule now scores live traffic: a DoS-like flood from one host.
    from app.services.detection import invalidate_rules
    invalidate_rules()
    _, key = ctx.source("zeek")
    from tests.conftest import ts
    base = ts(2).timestamp()
    flows = [{"ts": base + i * 0.02, "uid": f"D{i}", "id.orig_h": "172.16.50.5", "id.orig_p": 2000 + i,
              "id.resp_h": "10.2.0.1", "id.resp_p": 80, "proto": "tcp", "duration": 0.2, "orig_bytes": 300,
              "resp_bytes": 0, "conn_state": "S0", "orig_pkts": 2, "resp_pkts": 0} for i in range(300)]
    ctx.ingest(key, flows)
    ml = [a for a in ctx.alerts() if a["category"] == "ml_anomaly"]
    assert ml and ml[0]["model_version_id"], "production model should flag the flood"
    detail = ctx.c.get(f"/api/v1/alerts/{ml[0]['id']}", headers=ctx.h()).json()
    assert detail["model_version"]["version"] == 1 and 0 <= detail["detector_confidence"] <= 1
    assert "score" in detail["explanation"]["factors"]

    # Second version -> approve -> rollback to v1.
    reg2 = register(ctx.slug, [r for r in results if r["name"] == "network-xgboost"])
    v2 = reg2[0]["id"]
    ctx.c.post(f"/api/v1/models/versions/{v2}/validate", headers=h, json={})
    ctx.c.post(f"/api/v1/models/versions/{v2}/approve", headers=h, json={"note": "Newer data"})
    rb = ctx.c.post(f"/api/v1/models/{xgb['id']}/rollback", headers=h,
                    json={"version_id": v1["id"], "note": "v2 noisier in prod"})
    assert rb.status_code == 200 and rb.json() == {"production_version": 1, "archived_version": 2}

    # Tampered artifact is refused before unpickling.
    from pathlib import Path
    detail_v = ctx.c.get(f"/api/v1/models/versions/{v2}", headers=h).json()
    Path(detail_v["artifact_uri"]).write_bytes(b"tampered")
    val = ctx.c.post(f"/api/v1/models/versions/{v2}/validate", headers=h, json={}).json()
    assert not val["passed"] and val["checks"][0]["passed"] is False


def test_dataset_loader_maps_cicids_columns(tmp_path):
    csv = tmp_path / "cic.csv"
    pd.DataFrame({" Destination Port": [22, 80], " Flow Duration": [1_000_000, 5000], " Total Fwd Packets": [3, 1],
                  " Total Backward Packets": [2, 0], "Total Length of Fwd Packets": [300, 40],
                  " Total Length of Bwd Packets": [500, 0], " Label": ["BENIGN", "PortScan"]}).to_csv(csv, index=False)
    from app.ml.datasets import load_cicids
    df = load_cicids([str(csv)])
    assert list(df["label"]) == [0, 1] and df["duration"].iloc[0] == 1.0 and df["attack_type"].iloc[1] == "portscan"
    X = build_frame(df)
    assert X["conn_count_60s"].isna().all()   # not fabricated when the dataset can't support it
