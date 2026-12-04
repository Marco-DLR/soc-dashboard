from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.administration.schemas import (
    AdminActionResult, AuditPage, RoleList, RolePermissions, SessionPage, UserItem, UserPage,
)
from app.administration.service import list_audit, list_sessions, list_users
from app.db import get_db
from app.auth_routes import _require_same_origin
from app.human_auth import digest, require_roles
from app.models import AuthAuditEvent, User, UserSession, utcnow

router = APIRouter(prefix="/api/v1/administration", tags=["administration"])
_ADMIN = require_roles("admin")


def _same_origin(request: Request) -> None:
    _require_same_origin(request)


def _record(db: Session, actor: User, request: Request, *, action: str,
            outcome: str, username: str, resource_type: str | None = None,
            resource_id: str | None = None) -> None:
    source = request.client.host if request.client else "unknown"
    db.add(AuthAuditEvent(user_id=actor.id, action=action, outcome=outcome,
                          username_hash=digest(username), source_hash=digest(source),
                          resource_type=resource_type, resource_id=resource_id,
                          occurred_at=utcnow()))


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"


def _database_unavailable(db: Session) -> None:
    db.rollback()
    raise HTTPException(status_code=503, detail="Administration data is temporarily unavailable")


@router.get("/users", response_model=UserPage)
def users(response: Response, offset: int = Query(0, ge=0, le=1_000_000),
          limit: int = Query(50, ge=1, le=200), search: str | None = Query(None, max_length=320),
          role: Literal["viewer", "responder", "admin"] | None = None,
          active: bool | None = None,
          sort_by: Literal["username", "created_at", "last_login_at"] = "username",
          sort_order: Literal["asc", "desc"] = "asc",
          _admin: User = Depends(_ADMIN), db: Session = Depends(get_db)):
    _no_store(response)
    try:
        return list_users(db, offset=offset, limit=limit, search=search, role=role,
                          active=active, sort_by=sort_by, sort_order=sort_order)
    except SQLAlchemyError:
        _database_unavailable(db)


@router.get("/users/{user_id}", response_model=UserItem)
def user_detail(response: Response, user_id: int = Path(..., ge=1),
                _admin: User = Depends(_ADMIN), db: Session = Depends(get_db)):
    _no_store(response)
    try:
        user = db.get(User, user_id)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        latest = db.query(UserSession.last_seen_at).filter(UserSession.user_id == user_id).order_by(
            UserSession.last_seen_at.desc()).first()
        return {"id": user.id, "username": user.username, "role": user.role,
                "is_active": user.is_active, "created_at": user.created_at,
                "last_login_at": user.last_login_at,
                "last_activity_at": latest[0] if latest else None}
    except HTTPException:
        raise
    except SQLAlchemyError:
        _database_unavailable(db)


@router.get("/roles", response_model=RoleList)
def roles(response: Response, _admin: User = Depends(_ADMIN)):
    _no_store(response)
    return {"items": [
        RolePermissions(role="viewer", permissions=["events:read", "infrastructure:read", "sessions:self:read", "sessions:self:revoke"],
                        description="Consulta de eventos e infraestructura; consulta y revoca sus propias sesiones."),
        RolePermissions(role="responder", permissions=["events:read", "infrastructure:read", "sessions:self:read", "sessions:self:revoke"],
                        description="Actualmente tiene los mismos permisos que viewer, incluidos sus propios controles de sesión; no hay acciones de respuesta implementadas."),
        RolePermissions(role="admin", permissions=["events:read", "infrastructure:read", "sessions:self:read", "sessions:self:revoke", "roles:read", "users:manage", "sessions:manage", "audit:read"],
                        description="Lectura y administración de usuarios, sesiones y auditoría."),
    ]}


@router.get("/sessions", response_model=SessionPage)
def sessions(response: Response, offset: int = Query(0, ge=0, le=1_000_000),
             limit: int = Query(50, ge=1, le=200), user_id: int | None = Query(None, ge=1),
             state: Literal["active", "expired", "revoked"] | None = None,
             sort_order: Literal["asc", "desc"] = "desc",
             _admin: User = Depends(_ADMIN), db: Session = Depends(get_db)):
    _no_store(response)
    try:
        return list_sessions(db, offset=offset, limit=limit, user_id=user_id,
                             state=state, sort_order=sort_order)
    except SQLAlchemyError:
        _database_unavailable(db)


@router.post("/sessions/{session_id}/revoke", response_model=AdminActionResult)
def revoke_one(session_id: UUID, request: Request, response: Response,
               admin: User = Depends(_ADMIN), db: Session = Depends(get_db)):
    _same_origin(request)
    try:
        target = db.get(UserSession, str(session_id))
        if target is None:
            raise HTTPException(status_code=404, detail="Session not found")
        user = db.get(User, target.user_id)
        if target.revoked_at is None:
            target.revoked_at = utcnow()
            _record(db, admin, request, action="admin_session_revoked", outcome="success",
                    username=user.username if user else "unknown", resource_type="session",
                    resource_id=target.id)
            db.commit()
        _no_store(response)
        return {"status": "revoked", "count": 1}
    except HTTPException:
        raise
    except SQLAlchemyError:
        _database_unavailable(db)


@router.post("/users/{user_id}/revoke-sessions", response_model=AdminActionResult)
def revoke_user_sessions(request: Request, response: Response,
                         user_id: int = Path(..., ge=1),
                         admin: User = Depends(_ADMIN), db: Session = Depends(get_db)):
    _same_origin(request)
    try:
        target = db.get(User, user_id)
        if target is None:
            raise HTTPException(status_code=404, detail="User not found")
        now = utcnow()
        count = db.query(UserSession).filter(UserSession.user_id == user_id,
                                             UserSession.revoked_at.is_(None)).update(
            {UserSession.revoked_at: now}, synchronize_session=False,
        )
        _record(db, admin, request, action="admin_user_sessions_revoked", outcome="success",
                username=target.username, resource_type="user", resource_id=str(target.id))
        db.commit()
        _no_store(response)
        return {"status": "revoked", "count": count}
    except HTTPException:
        raise
    except SQLAlchemyError:
        _database_unavailable(db)


@router.get("/audit", response_model=AuditPage)
def audit(response: Response, offset: int = Query(0, ge=0, le=1_000_000),
          limit: int = Query(50, ge=1, le=200), since: datetime | None = None,
          until: datetime | None = None, user_id: int | None = Query(None, ge=1),
          action: str | None = Query(None, min_length=1, max_length=40),
          outcome: Literal["success", "failure", "expired", "rejected"] | None = None,
          resource_type: str | None = Query(None, min_length=1, max_length=40),
          resource_id: str | None = Query(None, min_length=1, max_length=128),
          sort_order: Literal["asc", "desc"] = "desc",
          _admin: User = Depends(_ADMIN), db: Session = Depends(get_db)):
    _no_store(response)
    if since and until and since > until:
        raise HTTPException(status_code=422, detail="since must be earlier than until")
    try:
        return list_audit(db, offset=offset, limit=limit, since=since, until=until,
                          user_id=user_id, action=action, outcome=outcome,
                          resource_type=resource_type, resource_id=resource_id,
                          sort_order=sort_order)
    except SQLAlchemyError:
        _database_unavailable(db)
