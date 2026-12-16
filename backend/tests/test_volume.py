"""Scenario 10: high-volume ingestion end to end (API -> parse -> store -> detect -> alert)."""
import time

from tests.conftest import sshd, ts


def test_high_volume_ingestion_all_events_stored(ctx):
    _, key = ctx.source("linux_auth")
    n_batches, per = 10, 1000
    t0 = time.perf_counter()
    for b in range(n_batches):
        lines = [sshd(ts(50, b * per + i * 0.01), True, f"u{i % 200}", f"10.{b}.{i // 250}.{i % 250 + 1}",
                      10000 + i) for i in range(per)]
        assert ctx.ingest(key, lines)["accepted"] == per
    elapsed = time.perf_counter() - t0
    total = ctx.c.get("/api/v1/events/search", headers=ctx.h(), params={"limit": 1}).json()["total"]
    assert total == n_batches * per
    rate = total / elapsed
    print(f"\n[volume] {total} events end-to-end in {elapsed:.2f}s = {rate:.0f} events/s (inline bus, 1 process)")
    assert rate > 300
