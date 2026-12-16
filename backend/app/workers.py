"""Stream workers: python -m app.workers <group>|scheduler|all

Each Kafka consumer group runs one handler pipeline with manual offset commits *after* the
handler (and its retries / DLQ write) completes -> at-least-once, never silently dropped.
Consumer lag per partition is exported to Prometheus and mirrored to Redis for the admin UI.
"""
import json
import logging
import signal
import sys
import threading
import time

from prometheus_client import start_http_server

from app.bus import deliver
from app.core import metrics
from app.core.config import get_settings
from app.core.deps import get_redis
from app.pipeline import GROUPS, resolve

log = logging.getLogger("sentinelx.workers")
_stop = threading.Event()


def heartbeat(name: str) -> None:
    try:
        get_redis().hset("sx:workers", name, time.time())
    except Exception:
        pass


def run_group(group: str) -> None:
    from kafka import KafkaConsumer
    from kafka.structs import TopicPartition  # noqa: F401

    s = get_settings()
    subs = {topic: resolve(path) for topic, path in GROUPS[group]}
    consumer = KafkaConsumer(*subs, bootstrap_servers=s.kafka_bootstrap, group_id=f"sentinelx-{group}",
                             enable_auto_commit=False, auto_offset_reset="earliest", max_poll_records=50,
                             value_deserializer=lambda b: json.loads(b.decode()), session_timeout_ms=30000,
                             max_poll_interval_ms=600000)
    log.info("worker %s consuming %s", group, list(subs))
    last_lag = 0.0
    while not _stop.is_set():
        batch = consumer.poll(timeout_ms=1000)
        for tp, records in batch.items():
            fn = subs[tp.topic]
            for rec in records:
                deliver(f"{group}:{fn.__name__}", fn, tp.topic, rec.value)
            consumer.commit()
        if time.time() - last_lag > 10:
            last_lag = time.time()
            heartbeat(group)
            lags = {}
            for tp in consumer.assignment():
                end = consumer.highwater(tp)
                pos = consumer.position(tp)
                if end is not None and pos is not None:
                    lag = max(0, end - pos)
                    metrics.CONSUMER_LAG.labels(group, tp.topic, tp.partition).set(lag)
                    lags[f"{group}:{tp.topic}:{tp.partition}"] = lag
            if lags:
                try:
                    get_redis().hset("sx:kafka:lag", mapping=lags)
                except Exception:
                    pass
    consumer.close()


def run_scheduler() -> None:
    from app.jobs import JOBS
    last = {k: 0.0 for k in JOBS}
    log.info("scheduler running jobs: %s", ", ".join(JOBS))
    while not _stop.is_set():
        heartbeat("scheduler")
        now = time.time()
        for name, (fn, every) in JOBS.items():
            if now - last[name] >= every:
                last[name] = now
                try:
                    res = fn()
                    log.info("job %s: %s", name, res)
                except Exception:
                    log.exception("job %s failed", name)
        _stop.wait(5)


def main(argv: list[str]) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    target = argv[0] if argv else "all"
    signal.signal(signal.SIGTERM, lambda *_: _stop.set())
    signal.signal(signal.SIGINT, lambda *_: _stop.set())
    start_http_server(get_settings().metrics_port)
    if target == "scheduler":
        run_scheduler()
    elif target == "all":
        threads = [threading.Thread(target=run_group, args=(g,), daemon=True) for g in GROUPS]
        threads.append(threading.Thread(target=run_scheduler, daemon=True))
        for t in threads:
            t.start()
        while not _stop.is_set():
            _stop.wait(1)
    elif target in GROUPS:
        run_group(target)
    else:
        sys.exit(f"unknown worker {target}; choose one of: {', '.join(GROUPS)}, scheduler, all")


if __name__ == "__main__":
    main(sys.argv[1:])
