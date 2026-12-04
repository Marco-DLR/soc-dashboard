from datetime import timedelta
import hashlib
import secrets
import uuid

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Cookie, Depends, HTTPException, Request
from sqlalchemy import delete, func, or_, text
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.models import AuthAuditEvent, LoginAttempt, User, UserSession, utcnow


ROLES = {"viewer", "responder", "admin"}
SESSION_COOKIE = "sentinel_session"
_password_hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
_dummy_password_hash = _password_hasher.hash(secrets.token_urlsafe(32))


def normalize_username(username: str) -> str:
    return username.strip().casefold()


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    _validate_password(password)
    return _password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def create_user(db: Session, username: str, password: str, role: str) -> User:
    username = normalize_username(username)
    if not username or len(username) > 320:
        raise ValueError("Username must contain 1 to 320 characters")
    if role not in ROLES:
        raise ValueError("Role must be viewer, responder, or admin")
    if db.query(User).filter(func.lower(User.username) == username).first():
        raise ValueError("A user with that username already exists")
    user = User(username=username, password_hash=hash_password(password), role=role, is_active=True)
    db.add(user)
    db.flush()
    return user


def bootstrap_admin(db: Session, username: str, password: str) -> User:
    _lock_admin_changes(db)
    if db.query(User).filter_by(role="admin").first() is not None:
        raise ValueError("An administrator already exists; bootstrap is one-time")
    user = create_user(db, username, password, "admin")
    _audit(db, user.id, "admin_bootstrap", "success", digest(user.username), None,
           resource_type="user", resource_id=str(user.id))
    db.commit()
    return user


def _lock_admin_changes(db: Session) -> None:
    # Serialize bootstrap and last-admin changes across API workers on PostgreSQL.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": 7291043162081})


def authenticate(db: Session, username: str, password: str, source_ip: str | None):
    now = utcnow()
    normalized = normalize_username(username)
    username_hash = digest(normalized)
    source_hash = digest(source_ip or "unknown")
    _lock_rate_keys(db, username_hash, source_hash)

    retention_cutoff = now - timedelta(hours=settings.auth_rate_limit_retention_hours)
    db.execute(delete(LoginAttempt).where(LoginAttempt.attempted_at < retention_cutoff))
    window_start = now - timedelta(minutes=settings.auth_login_window_minutes)
    recent_failures = db.query(LoginAttempt).filter(
        LoginAttempt.succeeded.is_(False), LoginAttempt.attempted_at >= window_start,
        or_(LoginAttempt.identifier_hash == username_hash, LoginAttempt.source_hash == source_hash),
    ).count()
    if recent_failures >= settings.auth_login_max_attempts:
        _audit_rate_limited(db, username_hash, source_hash, now, window_start)
        db.commit()
        raise HTTPException(status_code=429, detail="Too many login attempts; try again later")

    user = db.query(User).filter_by(username=normalized).first()
    encoded_password_hash = user.password_hash if user else _dummy_password_hash
    password_valid = verify_password(encoded_password_hash, password)
    if not user or not user.is_active or not password_valid:
        db.add(LoginAttempt(identifier_hash=username_hash, source_hash=source_hash,
                            attempted_at=now, succeeded=False))
        _audit(db, user.id if user else None, "login", "failure", username_hash, source_hash)
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid username or password")

    if _password_hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.last_login_at = now
    token = secrets.token_urlsafe(32)
    session = UserSession(
        id=str(uuid.uuid4()), user_id=user.id, token_hash=digest(token),
        created_at=now, expires_at=now + timedelta(minutes=settings.auth_session_lifetime_minutes),
        last_seen_at=now,
    )
    db.add(session)
    db.add(LoginAttempt(identifier_hash=username_hash, source_hash=source_hash,
                        attempted_at=now, succeeded=True))
    _audit(db, user.id, "login", "success", username_hash, source_hash)
    db.commit()
    return user, token, session.expires_at


def get_current_user(
    request: Request,
    session_token: str | None = Cookie(default=None, alias=SESSION_COOKIE),
    db: Session = Depends(get_db),
) -> User:
    if not session_token or len(session_token) > 128:
        raise HTTPException(status_code=401, detail="Authentication required")
    session = db.query(UserSession).filter_by(token_hash=digest(session_token)).first()
    now = utcnow()
    if session is None or session.revoked_at is not None:
        raise HTTPException(status_code=401, detail="Authentication required")
    user = db.get(User, session.user_id)
    expires_at = session.expires_at
    expires_at = expires_at.replace(tzinfo=now.tzinfo) if expires_at.tzinfo is None else expires_at.astimezone(now.tzinfo)
    if expires_at <= now:
        session.revoked_at = now
        _audit(db, session.user_id, "session_expired", "expired",
               digest(user.username if user else "unknown"), _source_hash(request))
        db.commit()
        raise HTTPException(status_code=401, detail="Session expired")
    if user is None or not user.is_active:
        session.revoked_at = now
        db.commit()
        raise HTTPException(status_code=401, detail="Authentication required")
    session.last_seen_at = now
    db.commit()
    return user


def require_roles(*roles: str):
    if not roles or any(role not in ROLES for role in roles):
        raise ValueError("At least one valid role is required")

    def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient role")
        return user

    return dependency


def revoke_current_session(db: Session, user: User, token: str, source_ip: str | None) -> None:
    row = db.query(UserSession).filter_by(token_hash=digest(token), user_id=user.id).first()
    if row is not None and row.revoked_at is None:
        row.revoked_at = utcnow()
    _audit(db, user.id, "logout", "success", digest(user.username), digest(source_ip or "unknown"))
    db.commit()


def _validate_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        raise ValueError("Password must contain 12 to 128 characters")


def _source_hash(request: Request) -> str:
    return digest(request.client.host if request.client else "unknown")


def _audit(db: Session, user_id, action, outcome, username_hash, source_hash,
           resource_type=None, resource_id=None):
    db.add(AuthAuditEvent(user_id=user_id, action=action, outcome=outcome,
                          username_hash=username_hash, source_hash=source_hash, occurred_at=utcnow(),
                          resource_type=resource_type, resource_id=resource_id))


def _audit_rate_limited(db: Session, username_hash: str, source_hash: str, now, window_start):
    existing = db.query(AuthAuditEvent).filter(
        AuthAuditEvent.action == "login_rate_limited",
        AuthAuditEvent.username_hash == username_hash,
        AuthAuditEvent.source_hash == source_hash,
        AuthAuditEvent.occurred_at >= window_start,
    ).first()
    if existing is None:
        _audit(db, None, "login_rate_limited", "failure", username_hash, source_hash)


def _lock_rate_keys(db: Session, username_hash: str, source_hash: str) -> None:
    if db.get_bind().dialect.name != "postgresql":
        return
    keys = sorted({_signed_lock_id(username_hash), _signed_lock_id(source_hash)})
    for lock_id in keys:
        db.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": lock_id})


def _signed_lock_id(value: str) -> int:
    number = int.from_bytes(bytes.fromhex(value[:16]), "big", signed=False)
    return number if number < 2**63 else number - 2**64
