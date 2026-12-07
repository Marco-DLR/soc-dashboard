CREATE TABLE IF NOT EXISTS security_events
(
  event_id String,
  agent_id String,
  server_id UInt64,
  source LowCardinality(String),
  event_type LowCardinality(String),
  severity LowCardinality(String),
  event_time DateTime64(3, 'UTC'),
  ingested_at DateTime64(3, 'UTC'),
  payload String,
  wazuh_index Nullable(String),
  wazuh_document_id Nullable(String),
  agent_name Nullable(String),
  rule_id Nullable(String),
  rule_description Nullable(String),
  source_ip Nullable(String),
  destination_ip Nullable(String),
  user_name Nullable(String),
  category Array(String),
  raw_event String,
  wazuh_ingestion_time Nullable(DateTime64(3, 'UTC'))
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toYYYYMM(event_time)
ORDER BY (server_id, source, event_time, event_id)
TTL toDateTime(event_time, 'UTC') + INTERVAL 365 DAY;
