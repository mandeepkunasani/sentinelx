#!/bin/sh
# Single-container start for small hosts (Render, Railway, Fly): one API process with the inline
# event bus, so parsing, detection and alerting run in-process without Kafka or separate workers.
# On first boot it also loads the demo organisation and labelled synthetic traffic (app.demo).
set -e
PORT="${PORT:-8000}"

alembic upgrade head
python -m app.cli seed

uvicorn app.main:app --host 0.0.0.0 --port "$PORT" --proxy-headers &
API_PID=$!

if [ "${SENTINELX_DEMO_ON_START:-false}" = "true" ]; then
  (
    for i in $(seq 1 60); do
      curl -fs "http://127.0.0.1:$PORT/health/live" >/dev/null 2>&1 && break
      sleep 2
    done
    # Skip if the demo organisation already exists (its admin can sign in).
    if curl -fs -X POST "http://127.0.0.1:$PORT/api/v1/auth/login" -H 'Content-Type: application/json' \
         -d '{"organization":"demo","email":"admin@demo.example.com","password":"Demo!Passw0rd#2026"}' >/dev/null 2>&1; then
      echo "Demo organisation already present"
    else
      echo "Loading demo organisation and synthetic traffic…"
      python -m app.demo --url "http://127.0.0.1:$PORT" || echo "Demo load failed (the API keeps running)"
    fi
  ) &
fi

wait "$API_PID"
