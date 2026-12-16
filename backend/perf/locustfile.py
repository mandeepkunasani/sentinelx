"""Locust load test: locust -f perf/locustfile.py --host http://localhost:8000
Analyst read traffic + a stream of ingestion batches. Set SX_ORG / SX_PASSWORD / SX_SOURCE_KEY."""
import os
import random
import time
import uuid

from locust import HttpUser, between, task

ORG = os.environ.get("SX_ORG", "demo")
PASSWORD = os.environ.get("SX_PASSWORD", "Demo!Passw0rd#2026")


class Analyst(HttpUser):
    wait_time = between(0.5, 2)

    def on_start(self):
        r = self.client.post("/api/v1/auth/login", json={"organization": ORG, "email": f"soc_analyst@{ORG}.example.com",
                                                         "password": PASSWORD})
        self.h = {"Authorization": f"Bearer {r.json()['access_token']}"}

    @task(4)
    def alerts(self):
        self.client.get("/api/v1/alerts?limit=50", headers=self.h, name="/alerts")

    @task(2)
    def overview(self):
        self.client.get("/api/v1/analytics/overview", headers=self.h, name="/analytics/overview")

    @task(2)
    def search(self):
        self.client.get("/api/v1/events/search", params={"q": random.choice(["failed", "root", "dns"]), "limit": 50},
                        headers=self.h, name="/events/search")


class Sensor(HttpUser):
    wait_time = between(1, 3)
    key = os.environ.get("SX_SOURCE_KEY")   # a zeek source's ingest key

    @task
    def ingest(self):
        if not self.key:
            return
        t = time.time()
        evs = [{"ts": t - random.random(), "uid": uuid.uuid4().hex, "id.orig_h": f"10.9.{random.randint(0, 9)}.{random.randint(1, 250)}",
                "id.orig_p": random.randint(1024, 65535), "id.resp_h": "10.200.0.1", "id.resp_p": 443, "proto": "tcp",
                "conn_state": "SF", "orig_bytes": 600, "resp_bytes": 5000} for _ in range(200)]
        self.client.post("/api/v1/ingest/events", headers={"X-Source-Key": self.key}, json={"events": evs, "origin": "synthetic"},
                         name="/ingest/events (200)")
