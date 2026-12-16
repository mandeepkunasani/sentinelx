"""Authentication & Authorization Service.

Refresh tokens look like "<session_id>.<secret>". Only sha256(secret) is stored. Each refresh
rotates the secret; presenting an old secret for a live session = token reuse = the whole
session is revoked (stolen-token defence).
"""
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, EmailStr, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import audit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.deps import Principal, client_ip, get_principal
from app.core.security import (create_access_token, create_mfa_token, decode_token, decrypt_secret,
                               encrypt_secret, hash_password, new_opaque_token, new_totp_secret, sha256_hex,
                               totp_uri, utcnow, validate_password_strength, verify_password, verify_totp)
from app.models import Organization, Role, User, UserSession

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


# ---------------------------------------------------------------- schemas
class RegisterIn(BaseModel):
    organization_name: str = Field(min_length=2, max_length=200)
    organization_slug: str = Field(pattern=r"^[a-z0-9-]{2,64}$")
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=200)
    password: str

    @field_validator("password")
    @classmethod
    def strong(cls, v):
        validate_password_strength(v)
        return v


class LoginIn(BaseModel):
    organization: str = Field(pattern=r"^[a-z0-9-]{2,64}$")
    email: EmailStr
    password: str = Field(max_length=256)


class MfaVerifyIn(BaseModel):
    mfa_token: str
    code: str = Field(pattern=r"^\d{6}$")


class RefreshIn(BaseModel):
    refresh_token: str = Field(max_length=256)


class CodeIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class PasswordChangeIn(BaseModel):
    current_password: str
    new_password: str

    @field_validator("new_password")
    @classmethod
    def strong(cls, v):
        validate_password_strength(v)
        return v


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


def user_out(u: User) -> dict:
    return {"id": str(u.id), "email": u.email, "full_name": u.full_name, "role": u.role.name,
            "organization_id": str(u.organization_id), "mfa_enabled": u.mfa_enabled, "is_active": u.is_active,
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
            "permissions": sorted(p.code for p in u.role.permissions)}


# ---------------------------------------------------------------- helpers
def _issue(db: Session, user: User, request: Request, mfa_verified: bool) -> TokenOut:
    s = get_settings()
    secret = new_opaque_token()
    sess = UserSession(user_id=user.id, refresh_token_hash=sha256_hex(secret), ip_address=client_ip(request),
                       user_agent=(request.headers.get("user-agent") or "")[:512], mfa_verified=mfa_verified,
                       expires_at=utcnow() + timedelta(days=s.refresh_token_days))
    db.add(sess)
    db.flush()
    user.last_login_at = utcnow()
    user.failed_login_count = 0
    user.locked_until = None
    return TokenOut(access_token=create_access_token(user.id, user.organization_id, user.role.name, sess.id),
                    refresh_token=f"{sess.id}.{secret}", expires_in=s.access_token_minutes * 60)


def _fail_login(db: Session, user: User | None, org_id, request: Request, reason: str) -> HTTPException:
    s = get_settings()
    if user is not None:
        user.failed_login_count += 1
        if user.failed_login_count >= s.max_failed_logins:
            user.locked_until = utcnow() + timedelta(minutes=s.lockout_minutes)
    audit(db, None, "auth.login", "user", user.id if user else None, outcome="denied", org_id=org_id,
          ip=client_ip(request), details={"reason": reason})
    db.commit()
    # Same message for unknown user / wrong password / locked: no account enumeration.
    return HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")


# ---------------------------------------------------------------- routes
@router.post("/register", status_code=201)
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)) -> dict:
    """Bootstraps a new organization with its first Super Administrator."""
    if not get_settings().allow_registration:
        raise HTTPException(403, "Self-service registration is disabled; ask an administrator")
    if db.scalar(select(Organization).where(Organization.slug == body.organization_slug)):
        raise HTTPException(409, "Organization slug already taken")
    org = Organization(name=body.organization_name, slug=body.organization_slug)
    db.add(org)
    db.flush()
    role = db.scalar(select(Role).where(Role.name == "super_admin", Role.organization_id.is_(None)))
    user = User(organization_id=org.id, email=body.email.lower(), full_name=body.full_name,
                password_hash=hash_password(body.password), role_id=role.id)
    db.add(user)
    db.flush()
    from app.services.bootstrap import bootstrap_organization
    bootstrap_organization(db, org)
    audit(db, None, "org.register", "organization", org.id, org_id=org.id, ip=client_ip(request),
          details={"admin": user.email})
    db.commit()
    return {"organization_id": str(org.id), "user_id": str(user.id)}


@router.post("/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)) -> dict:
    org = db.scalar(select(Organization).where(Organization.slug == body.organization, Organization.is_active))
    user = None
    if org:
        user = db.scalar(select(User).where(User.organization_id == org.id, User.email == body.email.lower()))
    ok = verify_password(body.password, user.password_hash if user else None)
    if user is None or not ok:
        raise _fail_login(db, user, org.id if org else None, request, "bad_credentials")
    if not user.is_active:
        raise _fail_login(db, user, org.id, request, "disabled")
    if user.locked_until and user.locked_until > utcnow():
        raise _fail_login(db, user, org.id, request, "locked")
    if user.mfa_enabled:
        db.commit()
        return {"mfa_required": True, "mfa_token": create_mfa_token(user.id)}
    tokens = _issue(db, user, request, mfa_verified=False)
    audit(db, None, "auth.login", "user", user.id, org_id=org.id, ip=client_ip(request))
    db.commit()
    return tokens.model_dump()


@router.post("/mfa/verify")
def mfa_verify(body: MfaVerifyIn, request: Request, db: Session = Depends(get_db)) -> dict:
    try:
        data = decode_token(body.mfa_token, "mfa")
    except Exception:
        raise HTTPException(401, "MFA session expired; log in again")
    user = db.get(User, uuid.UUID(data["sub"]))
    if not user or not user.mfa_enabled or not user.mfa_secret_encrypted:
        raise HTTPException(401, "Invalid MFA state")
    if not verify_totp(decrypt_secret(user.mfa_secret_encrypted), body.code):
        raise _fail_login(db, user, user.organization_id, request, "bad_mfa_code")
    tokens = _issue(db, user, request, mfa_verified=True)
    audit(db, None, "auth.login", "user", user.id, org_id=user.organization_id, ip=client_ip(request),
          details={"mfa": True})
    db.commit()
    return tokens.model_dump()


@router.post("/refresh")
def refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)) -> dict:
    try:
        sid, secret = body.refresh_token.split(".", 1)
        sess = db.get(UserSession, uuid.UUID(sid))
    except (ValueError, TypeError):
        sess = None
    if sess is None or sess.revoked_at or sess.expires_at < utcnow():
        raise HTTPException(401, "Invalid refresh token")
    if sess.refresh_token_hash != sha256_hex(secret):
        sess.revoked_at, sess.revoked_reason = utcnow(), "refresh_token_reuse"
        audit(db, None, "auth.refresh_reuse", "session", sess.id, outcome="denied",
              org_id=sess.user.organization_id, ip=client_ip(request))
        db.commit()
        raise HTTPException(401, "Refresh token reuse detected; session revoked")
    user = sess.user
    if not user.is_active:
        raise HTTPException(401, "Account disabled")
    new_secret = new_opaque_token()
    sess.refresh_token_hash = sha256_hex(new_secret)
    sess.last_used_at = utcnow()
    db.commit()
    s = get_settings()
    return TokenOut(access_token=create_access_token(user.id, user.organization_id, user.role.name, sess.id),
                    refresh_token=f"{sess.id}.{new_secret}", expires_in=s.access_token_minutes * 60).model_dump()


@router.post("/logout", status_code=204)
def logout(p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> None:
    sess = db.get(UserSession, p.session_id)
    sess.revoked_at, sess.revoked_reason = utcnow(), "logout"
    audit(db, p, "auth.logout", "session", sess.id)
    db.commit()


@router.get("/me")
def me(p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> dict:
    return user_out(db.get(User, p.user_id))


@router.get("/sessions")
def sessions(p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> list[dict]:
    """Login history for the current user (most recent 50)."""
    rows = db.scalars(select(UserSession).where(UserSession.user_id == p.user_id)
                      .order_by(UserSession.created_at.desc()).limit(50))
    return [{"id": str(s.id), "ip_address": str(s.ip_address) if s.ip_address else None, "user_agent": s.user_agent,
             "created_at": s.created_at.isoformat(), "last_used_at": s.last_used_at.isoformat(),
             "mfa_verified": s.mfa_verified, "revoked_at": s.revoked_at.isoformat() if s.revoked_at else None,
             "revoked_reason": s.revoked_reason, "current": s.id == p.session_id} for s in rows]


@router.delete("/sessions/{session_id}", status_code=204)
def revoke_session(session_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    sess = db.get(UserSession, session_id)
    if not sess or sess.user_id != p.user_id:
        raise HTTPException(404, "Session not found")
    sess.revoked_at, sess.revoked_reason = utcnow(), "user_revoked"
    audit(db, p, "auth.session_revoke", "session", session_id)
    db.commit()


@router.post("/mfa/setup")
def mfa_setup(p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> dict:
    user = db.get(User, p.user_id)
    if user.mfa_enabled:
        raise HTTPException(409, "MFA already enabled")
    secret = new_totp_secret()
    user.mfa_secret_encrypted = encrypt_secret(secret)
    db.commit()
    return {"secret": secret, "otpauth_uri": totp_uri(secret, user.email)}


@router.post("/mfa/enable")
def mfa_enable(body: CodeIn, p: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> dict:
    user = db.get(User, p.user_id)
    if not user.mfa_secret_encrypted or not verify_totp(decrypt_secret(user.mfa_secret_encrypted), body.code):
        raise HTTPException(400, "Invalid code")
    user.mfa_enabled = True
    audit(db, p, "auth.mfa_enable", "user", user.id)
    db.commit()
    return {"mfa_enabled": True}


@router.post("/password")
def change_password(body: PasswordChangeIn, p: Principal = Depends(get_principal),
                    db: Session = Depends(get_db)) -> dict:
    user = db.get(User, p.user_id)
    if not verify_password(body.current_password, user.password_hash):
        audit(db, p, "auth.password_change", "user", user.id, outcome="denied")
        db.commit()
        raise HTTPException(400, "Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    # Revoke every other session.
    for s in user.sessions:
        if s.id != p.session_id and s.revoked_at is None:
            s.revoked_at, s.revoked_reason = utcnow(), "password_change"
    audit(db, p, "auth.password_change", "user", user.id)
    db.commit()
    return {"changed": True}
