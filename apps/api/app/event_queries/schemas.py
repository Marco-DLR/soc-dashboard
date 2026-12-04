from datetime import datetime, timezone
import ipaddress
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.config import settings


class EventFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    date_from: datetime
    date_to: datetime
    server_id: int | None = Field(default=None, ge=0, le=2**64 - 1)
    agent_id: str | None = Field(default=None, min_length=1, max_length=64)
    severity: str | None = Field(default=None, min_length=1, max_length=20, pattern=r"^[A-Za-z0-9_-]+$")
    rule_id: str | None = Field(default=None, min_length=1, max_length=64)
    category: str | None = Field(default=None, min_length=1, max_length=120)
    source_ip: str | None = Field(default=None, min_length=1, max_length=64)
    destination_ip: str | None = Field(default=None, min_length=1, max_length=64)
    protocol: str | None = Field(default=None, min_length=1, max_length=24, pattern=r"^[A-Za-z0-9_-]+$")
    search: str | None = Field(default=None, min_length=3, max_length=100)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, value):
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError("IP filters must be IPv4 or IPv6 addresses") from None

    @model_validator(mode="after")
    def validate_time_window(self):
        if self.date_from.tzinfo is None or self.date_from.utcoffset() is None:
            raise ValueError("date_from must include a UTC offset")
        if self.date_to.tzinfo is None or self.date_to.utcoffset() is None:
            raise ValueError("date_to must include a UTC offset")
        self.date_from = self.date_from.astimezone(timezone.utc)
        self.date_to = self.date_to.astimezone(timezone.utc)
        if self.date_from >= self.date_to:
            raise ValueError("date_from must precede date_to")
        if (self.date_to - self.date_from).total_seconds() > settings.event_query_max_range_days * 86400:
            raise ValueError(f"Date range cannot exceed {settings.event_query_max_range_days} days")
        return self


class EventSearchQuery(EventFilters):
    sort_order: Literal["asc", "desc"] = "desc"
    page_size: int = Field(default=settings.event_query_default_page_size,
                           ge=1, le=settings.event_query_max_page_size)
    cursor: str | None = Field(default=None, max_length=4096)


class EventDetailQuery(EventFilters):
    pass


class EventRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: str
    event_time: datetime
    agent_id: str | None = None
    server_id: int
    server_name: str | None = None
    source: str
    severity: str | None = None
    rule_id: str | None = None
    rule_level: int | None = None
    rule_description: str | None = None
    event_category: list[str] | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    hostname: str | None = None
    username: str | None = None
    location: Any | None = None
    decoder: str | None = None
    manager: str | None = None
    index_name: str | None = None
    wazuh_document_id: str | None = None
    raw_event: Any | None = None


class EventPage(BaseModel):
    items: list[EventRecord]
    next_cursor: str | None = None
    page_size: int


class DimensionCount(BaseModel):
    value: str
    count: int


class ServerCount(BaseModel):
    server_id: int
    server_name: str | None = None
    count: int


class AgentCount(BaseModel):
    agent_id: str
    count: int


class EventSummary(BaseModel):
    total: int
    by_severity: list[DimensionCount]
    by_category: list[DimensionCount]
    by_server: list[ServerCount]
    by_agent: list[AgentCount]


class TimelineQuery(EventFilters):
    bucket: Literal["auto", "hour", "day"] = "auto"
    compare_from: datetime | None = None
    compare_to: datetime | None = None

    @model_validator(mode="after")
    def validate_comparison(self):
        if (self.compare_from is None) != (self.compare_to is None):
            raise ValueError("compare_from and compare_to must be supplied together")
        if self.compare_from is not None and self.compare_to is not None:
            if self.compare_from.tzinfo is None or self.compare_from.utcoffset() is None:
                raise ValueError("compare_from must include a UTC offset")
            if self.compare_to.tzinfo is None or self.compare_to.utcoffset() is None:
                raise ValueError("compare_to must include a UTC offset")
            self.compare_from = self.compare_from.astimezone(timezone.utc)
            self.compare_to = self.compare_to.astimezone(timezone.utc)
            if self.compare_from >= self.compare_to:
                raise ValueError("compare_from must precede compare_to")
            if self.compare_to - self.compare_from != self.date_to - self.date_from:
                raise ValueError("Comparison interval must have the same duration as the primary interval")
            if self.compare_from < self.date_to and self.compare_to > self.date_from:
                raise ValueError("Comparison and primary intervals must not overlap")
        return self


class TimelinePoint(BaseModel):
    period: Literal["current", "comparison"]
    bucket_time: datetime
    severity: str | None
    count: int


class TimelineResponse(BaseModel):
    bucket: Literal["hour", "day"]
    points: list[TimelinePoint]


class TopQuery(EventFilters):
    limit: int = Field(default=10, ge=1, le=100)
    sort_by: Literal["count", "severity"] = "count"


class TopRule(BaseModel):
    rule_id: str
    description: str | None = None
    rule_level: int | None = None
    count: int


class TopValue(BaseModel):
    value: str
    count: int


class TopNetworkResponse(BaseModel):
    source_ips: list[TopValue]
    destination_ips: list[TopValue]
    protocols: list[TopValue]
    source_ports: list[TopValue]
    destination_ports: list[TopValue]


class ServerSeverityCount(BaseModel):
    severity: str
    count: int


class ServerActivity(BaseModel):
    server_id: int
    server_name: str | None = None
    total: int
    by_severity: list[ServerSeverityCount]


class ServerActivityResponse(BaseModel):
    items: list[ServerActivity]
