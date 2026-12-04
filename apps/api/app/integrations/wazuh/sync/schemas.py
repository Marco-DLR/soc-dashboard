from datetime import datetime
from pydantic import BaseModel, ConfigDict


class SyncResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str
    window_from: datetime
    window_to: datetime
    events_processed: int = 0
    events_inserted: int = 0
    events_reprocessed: int = 0
    watermark: datetime | None = None
    run_id: int | None = None


class SyncStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: str
    index_pattern: str
    watermark: datetime | None
    last_success_at: datetime | None
    status: str
    last_error_code: str | None
    events_processed: int
    events_inserted: int
    events_reprocessed: int
