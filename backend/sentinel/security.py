import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass
from datetime import timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select

from .config import settings
from .db import get_db, lock
from .models import Audit, Control, RateBucket, SessionToken, User, now

passwords = PasswordHasher()
_dummy_hash = passwords.hash(secrets.token_urlsafe(32))
_jwks = None
ROLES = {"viewer": 0, "analyst": 1, "responder": 2, "admin": 3}
SECRET_PATTERN = re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key|authorization)(\s*[:=]\s*|\s+)([^\s,;]+)")


def aware(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def redact(value):
    if isinstance(value, dict):
        return {
            k: "[REDACTED]"
            if any(s in k.lower() for s in ("password", "secret", "token", "authorization"))
            else redact(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        value = re.sub(r"(?i)Bearer\s+[\w.~-]+", "Bearer [REDACTED]", value)
        return SECRET_PATTERN.sub(r"\1\2[REDACTED]", value)
    return value


def cipher():
    context_key = hmac.new(
        settings().secret_key.encode(), b"sentinel:sensor-credential-encryption:v1", hashlib.sha256
    ).digest()
    return Fernet(base64.urlsafe_b64encode(context_key))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def audit_hash(timestamp, actor, operation, detail, previous):
    raw = json.dumps([timestamp, actor, operation, detail, previous], sort_keys=True, separators=(",", ":"))
    return hmac.new(settings().audit_key.encode(), raw.encode(), hashlib.sha256).hexdigest()


def audit(db, actor, operation, detail):
    control = lock(db)
    previous = control.value.get("audit_head", "0" * 64)
    timestamp = now().isoformat()
    detail = redact(detail)
    hashed = audit_hash(timestamp, actor, operation, detail, previous)
    db.add(
        Audit(timestamp=timestamp, actor=actor, operation=operation, detail=detail, previous_hash=previous, hash=hashed)
    )
    control.value = {**control.value, "audit_head": hashed}
    db.flush()


def verify_audit(db):
    previous, count = "0" * 64, 0
    for row in db.scalars(select(Audit).order_by(Audit.seq)):
        if row.previous_hash != previous or not hmac.compare_digest(
            row.hash, audit_hash(row.timestamp, row.actor, row.operation, row.detail, previous)
        ):
            return {"valid": False, "checked": count, "broken_at": row.seq}
        previous, count = row.hash, count + 1
    head = db.get(Control, "write").value.get("audit_head", "0" * 64)
    return {"valid": hmac.compare_digest(head, previous), "checked": count}


def rate_limit(db, key, limit, seconds=60):
    lock(db)
    bucket_key = f"{key}:{int(time.time()) // seconds}"
    bucket = db.get(RateBucket, bucket_key)
    if bucket is None:
        bucket = RateBucket(key=bucket_key, count=0, expires_at=now() + timedelta(seconds=seconds * 2))
        db.add(bucket)
    if bucket.count >= limit:
        raise HTTPException(429, "Rate limit exceeded", headers={"Retry-After": str(seconds)})
    bucket.count += 1
    db.flush()


@dataclass
class Principal:
    id: str
    username: str
    role: str
    organization_id: str = "default"


def principal(request: Request, db=Depends(get_db)):
    authorization = request.headers.get("authorization", "")
    if authorization.startswith("Bearer "):
        cfg = settings()
        if not all((cfg.oidc_issuer, cfg.oidc_audience, cfg.oidc_jwks_url)):
            raise HTTPException(401, "OIDC is not configured")
        global _jwks
        try:
            if _jwks is None:
                if not cfg.oidc_jwks_url.startswith("https://"):
                    raise ValueError("JWKS requires HTTPS")
                _jwks = jwt.PyJWKClient(cfg.oidc_jwks_url, timeout=5, lifespan=300)
            token = authorization[7:]
            key = _jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                issuer=cfg.oidc_issuer,
                audience=cfg.oidc_audience,
                options={"require": ["exp", "iat", "sub", "iss", "aud"]},
            )
            roles = claims.get(cfg.oidc_role_claim, [])
            if not isinstance(roles, list):
                raise TypeError("Role claim must be an array")
            role = max((r for r in roles if r in ROLES), key=lambda r: ROLES[r], default=None)
            if role is None:
                raise ValueError("No KingsGuard role assigned")
            result = Principal(f"oidc:{claims['sub']}", claims.get("preferred_username", claims["sub"]), role)
        except (jwt.PyJWTError, ValueError, OSError):
            raise HTTPException(401, "Invalid identity token") from None
    else:
        token = request.cookies.get("sentinel_session", "")
        session = db.get(SessionToken, digest(token)) if token else None
        user = db.get(User, session.user_id) if session and aware(session.expires_at) > now() else None
        if not settings().local_auth or not user or user.disabled:
            raise HTTPException(401, "Authentication required")
        result = Principal(user.id, user.username, user.role, user.organization_id)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        check_origin(request)
    return result


def check_origin(request):
    if request.headers.get("x-sentinel-request") != "1":
        raise HTTPException(403, "KingsGuard request header required")
    origin = request.headers.get("origin")
    origins = set(settings().allowed_origins)
    if settings().desktop_mode and settings().desktop_origin:
        origins.add(settings().desktop_origin)
    if origin and origin not in origins:
        raise HTTPException(403, "Origin is not authorized")


def require(role):
    def dependency(user=Depends(principal)):
        if ROLES.get(user.role, -1) < ROLES[role]:
            raise HTTPException(403, f"Requires {role} role")
        return user

    return dependency


def authenticate(db, username, password):
    user = db.scalar(select(User).where(User.username == username))
    try:
        passwords.verify(user.password_hash if user else _dummy_hash, password)
    except (VerificationError, InvalidHashError):
        return None
    return user if user and not user.disabled else None
