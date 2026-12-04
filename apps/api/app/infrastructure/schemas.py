from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


OperationalState = Literal["pending", "unknown"]
SentinelAgentState = Literal["pending", "unknown", "revoked"]


class PageInfo(BaseModel):
    total: int = Field(ge=0)
    offset: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)


class ServerListItem(BaseModel):
    id: int
    name: str
    hostname: str
    environment: str
    operating_system: str | None
    architecture: str | None
    ip_address: str | None = None
    operating_system_version: str | None = None
    enabled: bool
    created_at: datetime
    operational_state: OperationalState
    last_heartbeat_at: datetime | None
    sentinel_agent_count: int = Field(ge=0)
    sentinel_agent_state: SentinelAgentState


class CollectorState(BaseModel):
    collector: str
    status: str
    updated_at: datetime


class SentinelAgentRecord(BaseModel):
    id: int
    public_id: str
    server_id: int
    server_name: str | None
    hostname: str | None
    version: str | None
    state: SentinelAgentState
    last_heartbeat_at: datetime | None
    last_successful_send_at: datetime | None = None
    pending_queue_count: int | None = None
    revoked_at: datetime | None
    created_at: datetime
    collectors: list[CollectorState] = Field(default_factory=list)


class ServerDetail(ServerListItem):
    sentinel_agents: list[SentinelAgentRecord] = Field(default_factory=list)
    cpu_percent: float | None = None
    memory_bytes: int | None = None
    disk_bytes: int | None = None
    uptime_seconds: int | None = None


class ServerPage(PageInfo):
    items: list[ServerListItem]


class SentinelAgentPage(PageInfo):
    items: list[SentinelAgentRecord]


class InfrastructureSummary(BaseModel):
    servers_total: int = Field(ge=0)
    servers_enabled: int = Field(ge=0)
    servers_disabled: int = Field(ge=0)
    servers_pending_heartbeat: int = Field(ge=0)
    servers_liveness_unknown: int = Field(ge=0)
    sentinel_agents_total: int = Field(ge=0)
    sentinel_agents_pending_heartbeat: int = Field(ge=0)
    sentinel_agents_liveness_unknown: int = Field(ge=0)
    sentinel_agents_revoked: int = Field(ge=0)
    wazuh_agents_total: int | None = None
    wazuh_agents_active: int | None = None
    wazuh_agents_disconnected: int | None = None
    wazuh_counts_observed_at: datetime | None = None
    operational_state_note: str


class IntegrationStatus(BaseModel):
    name: str
    status: Literal["available", "unavailable", "unknown", "not_configured"]
    configured: bool
    source: str | None = None
    updated_at: datetime | None = None
    last_sync_at: datetime | None = None
    sync_status: str | None = None
    sync_updated_at: datetime | None = None
    last_error_code: str | None = None
    message: str


class IntegrationsResponse(BaseModel):
    items: list[IntegrationStatus]


class WazuhAgentRecord(BaseModel):
    id: str
    name: str | None = None
    status: str | None = None
    version: str | None = None
    last_keep_alive: str | None = None
    groups: list[str] = Field(default_factory=list)
    sentinel_server_id: int | None = None
    association_status: Literal["unassociated"] = "unassociated"


class WazuhAgentsResponse(PageInfo):
    items: list[WazuhAgentRecord]
    api_status: Literal["available"]
    manager_state: Literal["running", "degraded", "unknown"]
    manager_status: dict[str, str] = Field(default_factory=dict)
    manager_version: str | None = None
    manager_hostname: str | None = None
    active_count: int
    disconnected_count: int
    integration_state: str
    last_sync_at: datetime | None = None


class InfrastructureError(BaseModel):
    model_config = ConfigDict(extra="forbid")
    detail: str
