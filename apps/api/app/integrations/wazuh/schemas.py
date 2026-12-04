from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class WazuhEnvelope(BaseModel):
    model_config = ConfigDict(extra="ignore")
    data: dict[str, Any] = Field(default_factory=dict)
    error: int = 0


class WazuhPage(BaseModel):
    model_config = ConfigDict(extra="ignore")
    items: list[dict[str, Any]] = Field(default_factory=list)
    total: int = 0
    offset: int = 0
    limit: int = 500


class WazuhManagerInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")
    api_version: str | None = None
    revision: str | None = None
    hostname: str | None = None
    timestamp: datetime | None = None


class WazuhManagerStatus(BaseModel):
    model_config = ConfigDict(extra="ignore")
    daemons: dict[str, str] = Field(default_factory=dict)


class WazuhSyncState(BaseModel):
    status: str
    wazuh_version: str | None = None
    last_sync_at: datetime | None = None
    last_error_code: str | None = None
