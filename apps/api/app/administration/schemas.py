from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

RoleName = Literal["viewer", "responder", "admin"]


class Page(BaseModel):
    total: int
    offset: int
    limit: int


class UserItem(BaseModel):
    id: int
    username: str
    role: RoleName
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None
    last_activity_at: datetime | None


class UserPage(Page):
    items: list[UserItem]


class SessionItem(BaseModel):
    id: str
    user_id: int
    username: str
    created_at: datetime
    expires_at: datetime
    last_seen_at: datetime
    revoked_at: datetime | None
    state: Literal["active", "expired", "revoked"]


class SessionPage(Page):
    items: list[SessionItem]


class AuditItem(BaseModel):
    id: int
    occurred_at: datetime
    actor_user_id: int | None
    actor_username: str | None
    action: str
    outcome: str
    resource_type: str | None
    resource_id: str | None


class AuditPage(Page):
    items: list[AuditItem]


class RolePermissions(BaseModel):
    role: RoleName
    permissions: list[str]
    description: str


class RoleList(BaseModel):
    items: list[RolePermissions]


class AdminActionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["revoked"]
    count: int
