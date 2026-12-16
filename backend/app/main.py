"""SENTINELX API gateway: REST under /api/v1, Socket.IO under /ws, Prometheus at /metrics."""
import logging

import socketio
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.core.http import RateLimitMiddleware, SecurityHeadersMiddleware, install_error_handlers
from app.ml.api import internal as ml_internal
from app.ml.api import router as models_router
from app.services import (admin, alerts, analytics, auth, incidents, ingestion, intel, notifications, search)
from app.services.realtime import create_socket_server

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
settings = get_settings()

api = FastAPI(title="SENTINELX", version="1.0.0", docs_url="/api/docs", openapi_url="/api/openapi.json",
              description="Defensive SOC / SIEM platform API. All routes enforce RBAC on the server.")
api.add_middleware(RateLimitMiddleware)
api.add_middleware(SecurityHeadersMiddleware)
api.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                   allow_headers=["Authorization", "Content-Type", "X-Source-Key"])
install_error_handlers(api)

for r in (auth.router, ingestion.router, search.router, alerts.router, incidents.router, intel.router,
          analytics.router, notifications.router, admin.router, models_router, ml_internal):
    api.include_router(r)


@api.get("/health/live", tags=["health"])
def live() -> dict:
    return {"status": "ok"}


@api.get("/health/ready", tags=["health"])
def ready(db: Session = Depends(get_db)) -> dict:
    db.execute(text("SELECT 1"))
    rev = db.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    return {"status": "ready", "env": settings.env, "schema_revision": rev, "bus": settings.bus}


@api.get("/metrics", include_in_schema=False)
def prometheus() -> Response:
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@api.on_event("startup")
def _warm_bus() -> None:
    from app.bus import get_bus
    get_bus()


# The ASGI app: Socket.IO handles /ws/socket.io, everything else goes to FastAPI.
if settings.env == "test":
    app = api
else:
    sio = create_socket_server()
    app = socketio.ASGIApp(sio, other_asgi_app=api, socketio_path="/ws/socket.io")
