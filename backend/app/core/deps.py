"""Request-scoped dependencies: current user, permission checks, Redis."""
import uuid
from dataclasses import dataclass, field
from functools import lru_cache

import jwt
import redis
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import decode_token

bearer = HTTPBearer(auto_error=False)


@lru_cache
def get_redis() -> redis.Redis:
    return redis.Redis.from_url(get_settings().redis_url, decode_responses=True)


@dataclass
class Principal:
    user_id: uuid.UUID
    org_id: uuid.UUID
    role: str
    session_id: uuid.UUID
    email: str
    permissions: set[str] = field(default_factory=set)
    ip: str | None = None

    def can(self, perm: str) -> bool:
        return perm in self.permissions


def client_ip(request: Request) -> str | None:
    """Client address as a validated IP (or None). X-Forwarded-For is honoured only behind our
    ingress (see docs/security.md); anything that isn't an IP is discarded."""
    import ipaddress
    fwd = request.headers.get("x-forwarded-for")
    raw = fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else None)
    try:
        return str(ipaddress.ip_address(raw)) if raw else None
    except ValueError:
        return None


def _unauthorized(msg: str = "Not authenticated") -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, msg, headers={"WWW-Authenticate": "Bearer"})


def get_principal(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer),
                  db: Session = Depends(get_db)) -> Principal:
    from app.models import User, UserSession

    if creds is None:
        raise _unauthorized()
    try:
        data = decode_token(creds.credentials, "access")
    except jwt.PyJWTError:
        raise _unauthorized("Invalid or expired token")
    sess = db.get(UserSession, uuid.UUID(data["sid"]))
    if sess is None or sess.revoked_at is not None:
        raise _unauthorized("Session revoked")
    user = db.scalar(select(User).where(User.id == uuid.UUID(data["sub"])))
    if user is None or not user.is_active:
        raise _unauthorized("Account disabled")
    # Permissions come from the DB on every request, so a role change applies immediately.
    p = Principal(user_id=user.id, org_id=user.organization_id, role=user.role.name, session_id=sess.id,
                  email=user.email, permissions={perm.code for perm in user.role.permissions},
                  ip=client_ip(request))
    request.state.principal = p
    return p


def require(*perms: str):
    """Backend authorization gate. Usage: principal = Depends(require("alerts:write"))."""
    def checker(request: Request, p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> Principal:
        missing = [x for x in perms if not p.can(x)]
        if missing:
            from app.core.audit import audit
            audit(db, p, "authz.denied", "route", request.url.path, outcome="denied",
                  details={"missing": missing, "method": request.method})
            db.commit()
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {', '.join(missing)}")
        return p
    return checker
