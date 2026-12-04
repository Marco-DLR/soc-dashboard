import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from app.integrations.wazuh.indexer.schemas import WazuhAlert
from app.integrations.wazuh.sync.exceptions import WazuhSyncEventError


def deterministic_event_id(index_name: str | None, document_id: str) -> str:
    if not index_name or not document_id:
        raise WazuhSyncEventError("Wazuh alert is missing its source index or document id")
    return hashlib.sha256(f"{index_name}\0{document_id}".encode("utf-8")).hexdigest()


def to_clickhouse_row(alert: WazuhAlert, *, ingested_at: datetime) -> dict[str, Any]:
    if alert.event_time is None:
        # security_events uses event_time in its partition and sorting keys; no truthful
        # value can be substituted if the source timestamp is absent.
        raise WazuhSyncEventError("Wazuh alert is missing its event timestamp")
    event_time = _utc(alert.event_time)
    sentinel_ingested_at = _utc(ingested_at)
    wazuh_ingestion_time = _utc(alert.ingestion_time) if alert.ingestion_time is not None else None
    raw = json.dumps(alert.raw_event, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    return {
        "event_id": deterministic_event_id(alert.wazuh_index, alert.wazuh_document_id),
        # Existing security_events requires non-null legacy identifiers. Empty agent_id
        # and server_id=0 are explicit unmapped sentinels, never source-derived facts.
        "agent_id": alert.agent_id or "",
        "server_id": 0,
        "source": "wazuh_indexer",
        "event_type": "alert",
        "severity": str(alert.rule_level) if alert.rule_level is not None else "",
        "event_time": event_time,
        "ingested_at": sentinel_ingested_at,
        "payload": raw,
        "wazuh_index": alert.wazuh_index,
        "wazuh_document_id": alert.wazuh_document_id,
        "agent_name": alert.agent_name,
        "rule_id": alert.rule_id,
        "rule_description": alert.rule_description,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "user_name": alert.user,
        "category": alert.category or [],
        "raw_event": raw,
        "wazuh_ingestion_time": wazuh_ingestion_time,
    }


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise WazuhSyncEventError("Wazuh event timestamp is missing its timezone")
    return value.astimezone(timezone.utc)
