from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class AlertQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    date_from: datetime
    date_to: datetime
    agent_id: str | None = Field(default=None, min_length=1, max_length=64)
    rule_level_min: int | None = Field(default=None, ge=0, le=16)
    rule_level_max: int | None = Field(default=None, ge=0, le=16)
    rule_id: str | None = Field(default=None, min_length=1, max_length=64)
    category: str | None = Field(default=None, min_length=1, max_length=120)
    source_ip: str | None = Field(default=None, min_length=1, max_length=64)
    destination_ip: str | None = Field(default=None, min_length=1, max_length=64)
    sort_order: Literal["asc", "desc"] = "desc"

    @model_validator(mode="after")
    def validate_window(self):
        if self.date_from.tzinfo is None or self.date_to.tzinfo is None:
            raise ValueError("date_from and date_to must include a timezone")
        if self.date_from >= self.date_to:
            raise ValueError("date_from must precede date_to")
        if self.rule_level_min is not None and self.rule_level_max is not None:
            if self.rule_level_min > self.rule_level_max:
                raise ValueError("rule_level_min must not exceed rule_level_max")
        return self


class WazuhAlert(BaseModel):
    model_config = ConfigDict(extra="ignore")
    event_id: str | None = None
    wazuh_document_id: str
    wazuh_index: str | None = None
    agent_id: str | None = None
    agent_name: str | None = None
    event_time: datetime | None = None
    ingestion_time: datetime | None = None
    rule_id: str | None = None
    rule_level: int | None = None
    rule_description: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    user: str | None = None
    category: list[str] | None = None
    raw_event: dict[str, Any]


class IndexerInfo(BaseModel):
    model_config = ConfigDict(extra="ignore")
    cluster_name: str | None = None
    node_name: str | None = None
    reported_version: str | None = None
    tagline: str | None = None


class AlertPage(BaseModel):
    model_config = ConfigDict(extra="ignore")
    items: list[WazuhAlert] = Field(default_factory=list)
    total: int = 0
    total_relation: str = "eq"
    pit_id: str | None = None
    next_search_after: list[Any] | None = None
    pagination_warning: str | None = None
