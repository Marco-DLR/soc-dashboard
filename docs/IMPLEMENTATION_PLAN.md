# Plan
1. Foundation: API, identidad de agentes, heartbeat, inventario, ingesta ClickHouse, outbox SQLite.
2. Integraciones de sólo lectura: Wazuh API/Indexer, Prometheus API, CrowdSec LAPI.
3. Agente robusto: rotación copytruncate, colector CrowdSec, salud de servicios, límites de outbox, mTLS/rotación.
4. Reporting: agregaciones por día/mes, comparativas, PDF ejecutivo/técnico/servidor.
5. Frontend: autenticación/RBAC, vistas y ECharts.
6. Producción: Alembic, backups, retención, pruebas de carga/seguridad y recuperación.
