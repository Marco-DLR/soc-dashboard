import json
from datetime import datetime, timezone
import clickhouse_connect
from app.config import settings

def insert_events(agent_id: str, server_id: int, events: list[dict]) -> int:
    client = clickhouse_connect.get_client(
        host=settings.clickhouse_host, port=settings.clickhouse_port,
        username=settings.sentinel_clickhouse_user, password=settings.sentinel_clickhouse_password,
        database=settings.clickhouse_database,
    )
    try:
        now = datetime.now(timezone.utc)
        rows = [[e["event_id"], agent_id, server_id, e["source"], e["event_type"],
                 e["severity"], e["event_time"], now,
                 json.dumps(e["payload"], separators=(",", ":"))] for e in events]
        client.insert("security_events", rows, column_names=[
            "event_id", "agent_id", "server_id", "source", "event_type",
            "severity", "event_time", "ingested_at", "payload"
        ])
        return len(rows)
    finally:
        client.close()


def insert_wazuh_alerts(rows: list[dict]) -> int:
    """Insert one bounded Wazuh page; successful return means ClickHouse ACKed it."""
    if not rows:
        return 0
    columns = [
        "event_id", "agent_id", "server_id", "source", "event_type", "severity",
        "event_time", "ingested_at", "payload", "wazuh_index", "wazuh_document_id",
        "agent_name", "rule_id", "rule_description", "source_ip", "destination_ip",
        "user_name", "category", "raw_event", "wazuh_ingestion_time",
    ]
    client = clickhouse_connect.get_client(
        host=settings.clickhouse_host, port=settings.clickhouse_port,
        username=settings.sentinel_clickhouse_user, password=settings.sentinel_clickhouse_password,
        database=settings.clickhouse_database,
        connect_timeout=settings.wazuh_sync_clickhouse_timeout_seconds,
        send_receive_timeout=settings.wazuh_sync_clickhouse_timeout_seconds,
    )
    try:
        values = [[row[column] for column in columns] for row in rows]
        client.insert("security_events", values, column_names=columns)
        return len(values)
    finally:
        client.close()
