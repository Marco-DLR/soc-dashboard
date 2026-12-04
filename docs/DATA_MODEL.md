# Modelo de datos

## PostgreSQL
- `servers`: id, name, hostname, environment, operating_system, architecture, active, created_at.
- `agents`: id, public_id, server_id, token_hash, version, last_seen_at, revoked_at, created_at.
- `agent_status`: id, agent_id, collector, status, details JSON, updated_at.
- Próximas tablas: `collection_runs`, `report_runs`, `daily_security_summary`, `monthly_security_summary`, `users`, `roles`, `audit_logs`.

## D6.3 — datos de infraestructura disponibles y ausentes

La vista de infraestructura reutiliza las columnas existentes: `servers` aporta ID, name, hostname, environment, operating_system, architecture, enabled (`active`) y created_at; `agents` aporta public ID, FK `server_id`, version, last_seen_at, revoked_at y created_at; `agent_status` aporta nombre/estado del collector y updated_at. El frontend/backend no exponen `token_hash` ni el JSON arbitrario `agent_status.details`.

El esquema no persiste IP de servidor, versión separada del sistema operativo, métricas de CPU/memoria/disco/uptime, hora de último ACK de envío ni tamaño de la cola SQLite. Esos datos se reportan como no disponibles. No existe una FK entre agentes Wazuh y servidores Sentinel. Los estados pending/unknown reflejan presencia o ausencia de heartbeat, pero sin TTL no expresan online/offline/stale. D6.3 no agregó tablas ni ejecutó migraciones.

## ClickHouse: security_events
- event_id, agent_id, server_id, source, event_type, severity, event_time, ingested_at, payload.
- `ReplacingMergeTree` permite convergencia eventual por clave de ordenación; no garantiza deduplicación inmediata. Usar `uniqExact(event_id)` o una tabla/vista deduplicada para informes exactos.

## Sistemas fuente
Wazuh Indexer conserva alertas originales; Prometheus conserva series temporales; CrowdSec LAPI conserva alertas/decisiones. Sentinel almacena sólo copias seleccionadas y agregados necesarios para informes.
