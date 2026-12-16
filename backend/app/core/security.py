"""Password hashing (argon2id), JWTs, refresh tokens, TOTP MFA, secret encryption, masking."""
import base64
import hashlib
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.fernet import Fernet

from app.core.config import get_settings

_ph = PasswordHasher()  # argon2id, library defaults (t=3, m=64MiB, p=4)
_DUMMY_HASH = _ph.hash("timing-equalizer")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- passwords
PASSWORD_RULE = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,128}$")


def validate_password_strength(pw: str) -> None:
    if not PASSWORD_RULE.match(pw):
        raise ValueError("Password must be 12-128 chars with upper, lower, digit and symbol")


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, hashed: str | None) -> bool:
    """Always runs one argon2 verify so unknown users cost the same time as known ones."""
    try:
        return _ph.verify(hashed or _DUMMY_HASH, pw) and hashed is not None
    except (VerifyMismatchError, InvalidHashError):
        return False


# ---------------------------------------------------------------- tokens
def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_opaque_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def create_access_token(user_id: uuid.UUID, org_id: uuid.UUID, role: str, session_id: uuid.UUID) -> str:
    s = get_settings()
    now = utcnow()
    payload = {"sub": str(user_id), "org": str(org_id), "role": role, "sid": str(session_id),
               "iss": s.jwt_issuer, "iat": now, "exp": now + timedelta(minutes=s.access_token_minutes),
               "typ": "access", "jti": uuid.uuid4().hex}
    return jwt.encode(payload, s.jwt_secret, algorithm="HS256")


def create_mfa_token(user_id: uuid.UUID) -> str:
    s = get_settings()
    now = utcnow()
    return jwt.encode({"sub": str(user_id), "typ": "mfa", "iss": s.jwt_issuer, "iat": now,
                       "exp": now + timedelta(minutes=5)}, s.jwt_secret, algorithm="HS256")


def decode_token(token: str, expected_type: str) -> dict:
    s = get_settings()
    data = jwt.decode(token, s.jwt_secret, algorithms=["HS256"], issuer=s.jwt_issuer,
                      options={"require": ["exp", "iat", "sub", "typ"]})
    if data.get("typ") != expected_type:
        raise jwt.InvalidTokenError("wrong token type")
    return data


# ---------------------------------------------------------------- MFA + encryption
def _fernet() -> Fernet:
    key = get_settings().fernet_key
    raw = base64.urlsafe_b64decode(key)
    if len(raw) != 32:
        raise ValueError("SENTINELX_FERNET_KEY must decode to 32 bytes")
    return Fernet(base64.urlsafe_b64encode(raw))


def encrypt_secret(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt_secret(token: str) -> str:
    return _fernet().decrypt(token.encode()).decode()


def new_totp_secret() -> str:
    return pyotp.random_base32()


def totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="SENTINELX")


def verify_totp(secret: str, code: str) -> bool:
    return bool(code) and code.isdigit() and pyotp.TOTP(secret).verify(code, valid_window=1)


# ---------------------------------------------------------------- sensitive data masking
_MASKS = [
    (re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)(\s*[=:]\s*|\"\s*:\s*\")([^\s\"&,;]+)"),
     r"\1\2***"),
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+"), r"\1***"),
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[CARD-REDACTED]"),
]


def mask_sensitive(text: str) -> str:
    for rx, repl in _MASKS:
        text = rx.sub(repl, text)
    return text
