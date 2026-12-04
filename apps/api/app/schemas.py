from datetime import datetime
import json
from typing import Any
from pydantic import BaseModel, Field, field_validator
from app.config import settings

class EventIn(BaseModel):
    event_id: str = Field(min_length=8, max_length=128)
    source: str = Field(min_length=2, max_length=40)
    event_type: str = Field(min_length=2, max_length=80)
    severity: str = Field(default="info", max_length=20)
    event_time: datetime
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("payload")
    @classmethod
    def enforce_payload_size(cls, value):
        size = len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        if size > settings.max_event_payload_bytes:
            raise ValueError("Event payload exceeds MAX_EVENT_PAYLOAD_BYTES")
        return value

class EventBatch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=settings.max_batch_size)

class HeartbeatIn(BaseModel):
    version: str = "0.1.0"
    hostname: str | None = None
    uptime_seconds: int | None = None

class InventoryIn(BaseModel):
    hostname: str
    operating_system: str | None = None
    architecture: str | None = None
    facts: dict[str, Any] = Field(default_factory=dict)

class CollectorStatusIn(BaseModel):
    collectors: list[dict[str, Any]] = Field(default_factory=list)
