from urllib.parse import urlsplit

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response, status
from sqlalchemy import func, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth_schemas import (
    AdminUserCreate, AdminUserUpdate, LoginRequest, SessionResponse,
    UserResponse, UserSessionResponse,
)
from app.config import settings
from app.db import get_db
from app.human_auth import (
    SESSION_COOKIE, _lock_admin_changes, authenticate, create_user, digest, get_current_user, normalize_username,
    require_roles, revoke_current_session,
)
from app.models import AuthAuditEvent, User, UserSession, utcnow


router = APIRouter(prefix="/api/v1/auth", tags=["human authentication"])


def _require_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        raise HTTPException(status_code=403, detail="Same-origin request required")
    parsed = urlsplit(origin)
    current = request.url
    # A trusted TLS proxy (for example Tailscale Serve) may forward HTTPS as
    # HTTP internally. Require a secure browser origin and exact authority;
    # do not compare with the proxy-facing request scheme.
    if parsed.scheme != "https" or parsed.netloc != current.netloc or parsed.path or parsed.query or parsed.fragment:
        raise HTTPException(status_code=403, detail="Same-origin request required")


@router.post("/login", response_model=SessionResponse)
def login(data: LoginRequest, request: Request, response: Response,
          db: Session = Depends(get_db)):
    _require_same_origin(request)
    user, token, expires_at = authenticate(
        db, data.username, data.password,
        request.client.host if request.client else None,
    )
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=settings.auth_session_lifetime_minutes * 60,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/api/v1",
    )
    response.headers["Cache-Control"] = "no-store"
    return SessionResponse(user=UserResponse.model_validate(user), expires_at=expires_at)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, db: Session = Depends(get_db),
           user: User = Depends(get_current_user)):
    _require_same_origin(request)
    token = request.cookies.get(SESSION_COOKIE, "")
    revoke_current_session(db, user, token, request.client.host if request.client else None)
    response.delete_cookie(key=SESSION_COOKIE, path="/api/v1", secure=True,
                           httponly=True, samesite="strict")
    response.headers["Cache-Control"] = "no-store"
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=UserResponse)
def me(response: Response, user: User = Depends(get_current_user)):
    response.headers["Cache-Control"] = "no-store"
    return user


@router.get("/sessions", response_model=list[UserSessionResponse])
def list_sessions(response: Response, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    return db.query(UserSession).filter_by(user_id=user.id).order_by(UserSession.created_at.desc()).all()


@router.delete("/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_session(session_id: UUID, request: Request, response: Response,
                   user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_same_origin(request)
    target = db.get(UserSession, str(session_id))
    if target is None:
        raise HTTPException(status_code=404, detail="Session not found")
    if target.user_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Insufficient role")
    if target.revoked_at is None:
        target.revoked_at = utcnow()
        target_user = db.get(User, target.user_id)
        db.add(AuthAuditEvent(
            user_id=user.id, action="session_revoked", outcome="success",
            username_hash=digest(target_user.username if target_user else "unknown"),
            source_hash=digest(request.client.host if request.client else "unknown"),
            resource_type="session", resource_id=target.id,
        ))
        db.commit()
    current_token = request.cookies.get(SESSION_COOKIE, "")
    if current_token and digest(current_token) == target.token_hash:
        response.delete_cookie(key=SESSION_COOKIE, path="/api/v1", secure=True,
                               httponly=True, samesite="strict")
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/users", response_model=list[UserResponse])
def list_users(response: Response, offset: int = Query(0, ge=0, le=1_000_000),
               limit: int = Query(100, ge=1, le=200),
               _admin: User = Depends(require_roles("admin")), db: Session = Depends(get_db)):
    response.headers["Cache-Control"] = "no-store"
    return db.query(User).order_by(User.username, User.id).offset(offset).limit(limit).all()


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def provision_user(data: AdminUserCreate, request: Request, response: Response,
                   admin: User = Depends(require_roles("admin")),
                   db: Session = Depends(get_db)):
    _require_same_origin(request)
    try:
        user = create_user(db, data.username, data.password, data.role)
    except ValueError as exc:
        db.add(AuthAuditEvent(user_id=admin.id, action="user_provision_rejected", outcome="rejected",
                              username_hash=digest(normalize_username(data.username)),
                              source_hash=digest(request.client.host if request.client else "unknown"),
                              resource_type="user"))
        db.commit()
        raise HTTPException(status_code=409, detail=str(exc)) from None
    db.add(AuthAuditEvent(
        user_id=admin.id, action="user_provisioned", outcome="success",
        username_hash=digest(user.username), source_hash=digest(request.client.host if request.client else "unknown"),
        resource_type="user", resource_id=str(user.id),
    ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="A user with that username already exists") from None
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=503, detail="Administration data is temporarily unavailable") from None
    db.refresh(user)
    response.headers["Cache-Control"] = "no-store"
    return user


@router.patch("/users/{user_id}", response_model=UserResponse)
def update_user(request: Request, data: AdminUserUpdate, response: Response,
                user_id: int = Path(..., ge=1), admin: User = Depends(require_roles("admin")),
                db: Session = Depends(get_db)):
    _require_same_origin(request)
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    _lock_admin_changes(db)
    db.refresh(user)
    previous_role, previous_active, previous_username = user.role, user.is_active, user.username
    next_role = data.role or user.role
    next_active = user.is_active if data.is_active is None else data.is_active
    next_username = normalize_username(data.username) if data.username is not None else user.username
    if not next_username:
        raise HTTPException(status_code=422, detail="Username must not be empty")
    if data.username is not None and db.query(User).filter(
        func.lower(User.username) == next_username, User.id != user.id,
    ).first():
        db.add(AuthAuditEvent(user_id=admin.id, action="user_update_rejected", outcome="rejected",
                              username_hash=digest(next_username), source_hash=digest(request.client.host if request.client else "unknown"),
                              resource_type="user", resource_id=str(user.id)))
        db.commit()
        raise HTTPException(status_code=409, detail="A user with that username already exists")
    if user.id == admin.id and not next_active:
        db.add(AuthAuditEvent(user_id=admin.id, action="user_self_deactivation_rejected", outcome="rejected",
                              username_hash=digest(user.username), source_hash=digest(request.client.host if request.client else "unknown"),
                              resource_type="user", resource_id=str(user.id)))
        db.commit()
        raise HTTPException(status_code=409, detail="An administrator cannot deactivate their own account")
    if user.role == "admin" and user.is_active and (next_role != "admin" or not next_active):
        active_admins = db.query(func.count(User.id)).filter_by(role="admin", is_active=True).scalar()
        if active_admins <= 1:
            db.add(AuthAuditEvent(user_id=admin.id, action="last_admin_change_rejected", outcome="rejected",
                                  username_hash=digest(user.username), source_hash=digest(request.client.host if request.client else "unknown"),
                                  resource_type="user", resource_id=str(user.id)))
            db.commit()
            raise HTTPException(status_code=409, detail="Cannot disable or demote the last active administrator")
    user.role = next_role
    user.is_active = next_active
    user.username = next_username
    if not next_active:
        db.execute(update(UserSession).where(
            UserSession.user_id == user.id, UserSession.revoked_at.is_(None),
        ).values(revoked_at=utcnow()))
    actions = []
    if previous_active != next_active:
        actions.append("user_activated" if next_active else "user_deactivated")
    if previous_role != next_role:
        actions.append("user_role_changed")
    if previous_username != next_username:
        actions.append("user_renamed")
    if not actions:
        actions.append("user_updated")
    for action in actions:
        db.add(AuthAuditEvent(
            user_id=admin.id, action=action, outcome="success",
            username_hash=digest(user.username), source_hash=digest(request.client.host if request.client else "unknown"),
            resource_type="user", resource_id=str(user.id),
        ))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="A user with that username already exists") from None
    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(status_code=503, detail="Administration data is temporarily unavailable") from None
    db.refresh(user)
    response.headers["Cache-Control"] = "no-store"
    return user
