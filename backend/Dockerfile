# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 MLFLOW_DISABLE_AGENT_HINT=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 curl && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
# CPU-only PyTorch wheel keeps the image ~1 GB smaller than the CUDA build.
RUN pip install --index-url https://download.pytorch.org/whl/cpu torch==2.* && pip install -r requirements.txt
COPY . .
RUN useradd --system --uid 10001 --home /app sentinelx && mkdir -p /app/model_store && chown -R sentinelx /app
USER sentinelx
EXPOSE 8000 9101
# Default: API. Workers use the same image: `python -m app.workers <group>|scheduler|all`.
CMD ["sh", "-c", "alembic upgrade head && python -m app.cli seed && uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 2 --proxy-headers"]
