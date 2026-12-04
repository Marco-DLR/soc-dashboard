-- Additive D3 migration for existing security_events installations.
-- Apply explicitly after reviewing the target database; never run against production by accident.
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS wazuh_index Nullable(String);
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS wazuh_document_id Nullable(String);
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS agent_name Nullable(String);
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS rule_id Nullable(String);
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS rule_description Nullable(String);
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS source_ip Nullable(String);
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS destination_ip Nullable(String);
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS user_name Nullable(String);
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS category Array(String) DEFAULT [];
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS raw_event String DEFAULT '{}';
ALTER TABLE security_events ADD COLUMN IF NOT EXISTS wazuh_ingestion_time Nullable(DateTime64(3, 'UTC'));
