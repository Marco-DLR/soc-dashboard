from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    role: Literal["viewer", "responder", "admin"]
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None
    last_activity_at: datetime | None = None


class SessionResponse(BaseModel):
    user: UserResponse
    expires_at: datetime


class UserSessionResponse(BaseModel):
    id: str
    created_at: datetime
    expires_at: datetime
    last_seen_at: datetime
    revoked_at: datetime | None


class AdminUserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=12, max_length=128)
    role: Literal["viewer", "responder", "admin"]


class AdminUserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["viewer", "responder", "admin"] | None = None
    is_active: bool | None = None
    username: str | None = Field(default=None, min_length=1, max_length=320)

    @model_validator(mode="after")
    def require_update(self):
        if self.role is None and self.is_active is None and self.username is None:
            raise ValueError("At least one user field must be supplied")
        return self
