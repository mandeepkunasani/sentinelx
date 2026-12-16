"""Event bus (Phase 5).

Two interchangeable transports with identical delivery semantics:

* InlineBus - publish() enqueues; the queue is drained in FIFO order in the calling thread.
  Used for local single-node runs and tests. Same handlers, same retry/DLQ code path.
* KafkaBus  - publish() produces to Kafka (acks=all, idempotent producer). Handlers run in
  `python -m app.workers <group>` processes, one consumer group per stage.

Messages are batch envelopes: {"schema","topic","org","key","items":[...],"trace_id","produced_at"}.
Delivery is at-least-once; every handler is idempotent (see docs/kafka-topics.md).
"""
import json
import logging
import threading
import time
import traceback
import uuid
from collections import deque
from collections.abc import Callable
from datetime import datetime, timezone

from app.core import metrics
from app.core.config import get_settings

log = logging.getLogger("sentinelx.bus")


class T:
    RAW = "raw.security.events"
    NORMALIZED = "normalized.security.events"
    NETWORK = "network.telemetry"
    AUTH = "authentication.events"
    SUSPICIOUS = "suspicious.activities"
    ALERTS = "threat.alerts"
    INCIDENTS = "incident.events"

    ALL = [RAW, NORMALIZED, NETWORK, AUTH, SUSPICIOUS, ALERTS, INCIDENTS]


class NonRetryable(Exception):
    """Raise (or subclass) for errors a retry cannot fix: bad payload, schema violation."""


Handler = Callable[[dict], None]
RETRY_DELAYS = [0.05, 0.25, 1.0]  # 3 retries after the first attempt


def envelope(topic: str, org: str | None, key: str | None, items: list, schema: str = "batch/v1",
             trace_id: str | None = None) -> dict:
    return {"schema": schema, "topic": topic, "org": org, "key": key, "items": items,
            "trace_id": trace_id or uuid.uuid4().hex, "produced_at": datetime.now(timezone.utc).isoformat()}


def record_dead_letter(topic: str, handler: str, env: dict, exc: BaseException, attempts: int) -> None:
    """Persist in Postgres (admin can inspect and replay). Never raises."""
    from app.core.db import SessionLocal
    from app.models import DeadLetter

    metrics.DEAD_LETTERS.labels(topic, handler).inc()
    try:
        with SessionLocal() as db:
            org = env.get("org")
            db.add(DeadLetter(organization_id=uuid.UUID(org) if org else None, topic=topic, handler=handler,
                              payload=json.loads(json.dumps(env, default=str)), error_type=type(exc).__name__,
                              error_message="".join(traceback.format_exception_only(exc)).strip()[:4000],
                              attempts=attempts))
            db.commit()
    except Exception:  # last resort: the log line is the record
        log.exception("could not persist dead letter topic=%s handler=%s payload=%s", topic, handler,
                      json.dumps(env, default=str)[:2000])


def deliver(name: str, fn: Handler, topic: str, env: dict, delays: list[float] | None = None) -> bool:
    """Run one handler with retries; DLQ on exhaustion. Returns True if handled."""
    from app.services.parsers import ParseError

    delays = RETRY_DELAYS if delays is None else delays
    attempt = 0
    while True:
        attempt += 1
        try:
            fn(env)
            return True
        except (NonRetryable, ParseError) as e:
            record_dead_letter(topic, name, env, e, attempt)
            get_bus().publish_dlq(topic, env, e, name)
            return False
        except Exception as e:  # transient until proven otherwise
            if attempt > len(delays):
                log.error("handler %s failed after %d attempts: %s", name, attempt, e)
                record_dead_letter(topic, name, env, e, attempt)
                get_bus().publish_dlq(topic, env, e, name)
                return False
            metrics.HANDLER_RETRIES.labels(name).inc()
            time.sleep(delays[attempt - 1])


class Bus:
    def __init__(self):
        self.subscriptions: dict[str, list[tuple[str, Handler]]] = {}

    def subscribe(self, topic: str, group: str, fn: Handler) -> None:
        self.subscriptions.setdefault(topic, []).append((group, fn))

    def publish(self, topic: str, env: dict) -> None:
        raise NotImplementedError

    def publish_dlq(self, topic: str, env: dict, exc: BaseException, handler: str) -> None:
        pass


class InlineBus(Bus):
    def __init__(self, retry_delays: list[float] | None = None):
        super().__init__()
        self._local = threading.local()
        self.retry_delays = retry_delays

    def publish(self, topic: str, env: dict) -> None:
        q = getattr(self._local, "q", None)
        if q is None:
            q = self._local.q = deque()
        q.append((topic, env))
        if getattr(self._local, "draining", False):
            return
        self._local.draining = True
        try:
            while q:
                t, e = q.popleft()
                for group, fn in self.subscriptions.get(t, []):
                    deliver(f"{group}:{fn.__name__}", fn, t, e, self.retry_delays)
        finally:
            self._local.draining = False


class KafkaBus(Bus):
    def __init__(self, bootstrap: str):
        super().__init__()
        from kafka import KafkaProducer
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap, acks="all", linger_ms=5, retries=5,
            enable_idempotence=True, max_in_flight_requests_per_connection=5, compression_type="gzip",
            key_serializer=lambda k: (k or "").encode(),
            value_serializer=lambda v: json.dumps(v, default=str).encode())

    def publish(self, topic: str, env: dict) -> None:
        # .get() makes the API respond only once Kafka has the data (no silent loss on 202).
        self.producer.send(topic, key=env.get("key"), value=env).get(timeout=10)

    def publish_dlq(self, topic: str, env: dict, exc: BaseException, handler: str) -> None:
        try:
            self.producer.send(f"{topic}.dlq", key=env.get("key"), value={
                "original_topic": topic, "handler": handler, "error_type": type(exc).__name__,
                "error_message": str(exc)[:2000], "failed_at": datetime.now(timezone.utc).isoformat(),
                "payload": env}).get(timeout=10)
        except Exception:
            log.exception("failed to publish to %s.dlq (Postgres dead_letters still has it)", topic)


_bus: Bus | None = None
_lock = threading.Lock()


def get_bus() -> Bus:
    global _bus
    if _bus is None:
        with _lock:
            if _bus is None:
                s = get_settings()
                b: Bus = KafkaBus(s.kafka_bootstrap) if s.bus == "kafka" else InlineBus()
                from app.pipeline import register_handlers
                register_handlers(b)
                _bus = b
    return _bus


def set_bus(bus: Bus | None) -> None:
    """Tests swap in an InlineBus with zero retry delays."""
    global _bus
    _bus = bus
