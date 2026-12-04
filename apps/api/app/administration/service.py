from datetime import datetime, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import AuthAuditEvent, User, UserSession, utcnow


def _aware(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def list_users(db: Session, *, offset: int, limit: int, search: str | None,
               role: str | None, active: bool | None, sort_by: str, sort_order: str):
    latest = func.max(UserSession.last_seen_at).label("last_activity_at")
    query = db.query(User, latest).outerjoin(UserSession, UserSession.user_id == User.id).group_by(User.id)
    if search:
        query = query.filter(User.username.ilike(f"%{search}%"))
    if role:
        query = query.filter(User.role == role)
    if active is not None:
        query = query.filter(User.is_active.is_(active))
    total = query.count()
    column = {"username": User.username, "created_at": User.created_at,
              "last_login_at": User.last_login_at}.get(sort_by, User.username)
    column = column.desc() if sort_order == "desc" else column.asc()
    rows = query.order_by(column, User.id.asc()).offset(offset).limit(limit).all()
    return {
        "items": [
            {"id": user.id, "username": user.username, "role": user.role,
             "is_active": user.is_active, "created_at": user.created_at,
             "last_login_at": user.last_login_at, "last_activity_at": activity}
            for user, activity in rows
        ],
        "total": total, "offset": offset, "limit": limit,
    }


def list_sessions(db: Session, *, offset: int, limit: int, user_id: int | None, state: str | None,
                  sort_order: str):
    now = utcnow()
    query = db.query(UserSession, User.username).join(User, User.id == UserSession.user_id)
    if user_id is not None:
        query = query.filter(UserSession.user_id == user_id)
    if state == "active":
        query = query.filter(UserSession.revoked_at.is_(None), UserSession.expires_at > now)
    elif state == "expired":
        query = query.filter(UserSession.revoked_at.is_(None), UserSession.expires_at <= now)
    elif state == "revoked":
        query = query.filter(UserSession.revoked_at.is_not(None))
    total = query.count()
    order = UserSession.created_at.desc() if sort_order == "desc" else UserSession.created_at.asc()
    rows = query.order_by(order, UserSession.id.asc()).offset(offset).limit(limit).all()
    items = []
    for row, username in rows:
        if row.revoked_at is not None:
            row_state = "revoked"
        elif _aware(row.expires_at) <= _aware(now):
            row_state = "expired"
        else:
            row_state = "active"
        items.append({"id": row.id, "user_id": row.user_id, "username": username,
                      "created_at": row.created_at, "expires_at": row.expires_at,
                      "last_seen_at": row.last_seen_at, "revoked_at": row.revoked_at,
                      "state": row_state})
    return {"items": items, "total": total, "offset": offset, "limit": limit}


def list_audit(db: Session, *, offset: int, limit: int, since: datetime | None,
               until: datetime | None, user_id: int | None, action: str | None,
               outcome: str | None, resource_type: str | None, resource_id: str | None,
               sort_order: str):
    query = db.query(AuthAuditEvent, User.username).outerjoin(User, User.id == AuthAuditEvent.user_id)
    if since is not None:
        query = query.filter(AuthAuditEvent.occurred_at >= since)
    if until is not None:
        query = query.filter(AuthAuditEvent.occurred_at <= until)
    if user_id is not None:
        query = query.filter(AuthAuditEvent.user_id == user_id)
    if action:
        query = query.filter(AuthAuditEvent.action == action)
    if outcome:
        query = query.filter(AuthAuditEvent.outcome == outcome)
    if resource_type:
        query = query.filter(AuthAuditEvent.resource_type == resource_type)
    if resource_id:
        query = query.filter(AuthAuditEvent.resource_id == resource_id)
    total = query.count()
    order = AuthAuditEvent.occurred_at.desc() if sort_order == "desc" else AuthAuditEvent.occurred_at.asc()
    rows = query.order_by(order, AuthAuditEvent.id.desc()).offset(offset).limit(limit).all()
    def actor_for(row: AuthAuditEvent, username: str | None):
        # Some legacy records use user_id for the attempted/affected account,
        # not an authenticated actor. Do not present that subject as the actor.
        if row.source_hash is None or row.action in {"login_rate_limited", "session_expired"} or (
            row.action == "login" and row.outcome != "success"
        ):
            return None, None
        return row.user_id, username

    return {
        "items": [{"id": row.id, "occurred_at": row.occurred_at,
                   "actor_user_id": actor_for(row, username)[0],
                   "actor_username": actor_for(row, username)[1],
                   "action": row.action, "outcome": row.outcome,
                   "resource_type": row.resource_type, "resource_id": row.resource_id}
                  for row, username in rows],
        "total": total, "offset": offset, "limit": limit,
    }
