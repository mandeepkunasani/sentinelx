.PHONY: help setup infra up down migrate seed api web workers demo train test e2e bench logs

help:          ## list targets
	@grep -E '^[a-z-]+:.*##' Makefile | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

setup:         ## one-time: venv, Python + Node deps, .env
	test -f .env || cp .env.example .env
	cd backend && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt torch
	cd frontend && npm install

infra:         ## Postgres + Redis only (enough for inline-bus local dev)
	docker compose up -d postgres redis

up:            ## full stack: Kafka bus, workers, OpenSearch, UI :8080, Prometheus :9090, Grafana :3000, MLflow :5000
	docker compose up -d --build

down:
	docker compose down

migrate:       ## apply DB migrations
	cd backend && .venv/bin/alembic upgrade head

seed:          ## roles + permissions (idempotent)
	cd backend && .venv/bin/python -m app.cli seed

api:           ## API on :8000 with reload (inline bus)
	cd backend && .venv/bin/uvicorn app.main:app --reload --port 8000

web:           ## UI on :5173 (proxies to :8000)
	cd frontend && npm run dev

demo:          ## send labelled synthetic attack + normal traffic into org "demo"
	cd backend && .venv/bin/python -m app.demo --url http://localhost:8000

train:         ## train all 4 models on synthetic data for org "demo" (candidates only)
	cd backend && .venv/bin/python -m app.ml.train --org demo --dataset synthetic --report ../docs/model-evaluation-report.md

test:          ## backend test suite (needs Postgres + Redis)
	cd backend && .venv/bin/pytest -q -p no:warnings

e2e:           ## browser tests (needs `make api web demo` running)
	cd frontend && npx playwright test

bench:         ## performance benchmark against a running API
	cd backend && .venv/bin/python -m perf.bench --url http://localhost:8000

logs:
	docker compose logs -f --tail=100
