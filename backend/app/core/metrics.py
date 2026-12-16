"""Prometheus metrics. Every process exposes /metrics (API) or a metrics port (workers)."""
from prometheus_client import Counter, Gauge, Histogram

HTTP_LATENCY = Histogram("sentinelx_http_request_seconds", "API latency", ["method", "route", "status"],
                         buckets=(.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5))
EVENTS_RECEIVED = Counter("sentinelx_events_received_total", "Events accepted at ingestion", ["source_type"])
EVENTS_REJECTED = Counter("sentinelx_events_rejected_total", "Events rejected at ingestion", ["reason"])
EVENTS_DUPLICATE = Counter("sentinelx_events_duplicate_total", "Duplicate events skipped")
EVENTS_STORED = Counter("sentinelx_events_stored_total", "Normalized events stored", ["category"])
PIPELINE_LATENCY = Histogram("sentinelx_pipeline_latency_seconds", "Receive -> stored+detected",
                             buckets=(.001, .005, .01, .025, .05, .1, .25, .5, 1, 2, 5, 10))
ALERTS_CREATED = Counter("sentinelx_alerts_created_total", "Alerts created", ["severity", "rule"])
ALERTS_SUPPRESSED = Counter("sentinelx_alerts_suppressed_total", "Duplicate alert occurrences merged", ["rule"])
ALERT_LATENCY = Histogram("sentinelx_alert_latency_seconds", "Event time of trigger -> alert committed",
                          buckets=(.01, .05, .1, .25, .5, 1, 2, 5, 10, 30))
ML_INFERENCE = Histogram("sentinelx_ml_inference_seconds", "Model scoring latency", ["model"],
                         buckets=(.0005, .001, .0025, .005, .01, .025, .05, .1, .25))
ML_UNAVAILABLE = Counter("sentinelx_ml_unavailable_total", "Scoring skipped because ML was unavailable")
INTEL_UNAVAILABLE = Counter("sentinelx_intel_unavailable_total", "Enrichment skipped because intel failed")
HANDLER_RETRIES = Counter("sentinelx_handler_retries_total", "Handler retries", ["handler"])
DEAD_LETTERS = Counter("sentinelx_dead_letters_total", "Messages sent to DLQ", ["topic", "handler"])
CONSUMER_LAG = Gauge("sentinelx_kafka_consumer_lag", "Consumer lag", ["group", "topic", "partition"])
RATE_LIMIT_ERRORS = Counter("sentinelx_rate_limit_backend_errors_total", "Rate limiter backend errors")
NOTIFICATIONS = Counter("sentinelx_notifications_total", "Notifications", ["channel", "status"])
