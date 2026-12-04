import type { DashboardData, EventRecord, InfrastructureAgent, InfrastructureServerDetail, InfrastructureSummary, IntegrationStatus, User, WazuhAgentsResponse } from "../app/lib/api";

export const viewer: User = {
  id: 3,
  username: "analyst@example.test",
  role: "viewer",
  is_active: true,
  created_at: "2026-12-01T12:00:00Z",
  last_login_at: "2026-12-03T12:00:00Z",
};

export const admin: User = { ...viewer, id: 1, username: "admin@example.test", role: "admin" };

export const dashboardFixture: DashboardData = {
  summary: { data: {
    total: 12,
    by_severity: [{ value: "10", count: 5 }, { value: "5", count: 4 }, { value: "unknown", count: 3 }],
    by_category: [{ value: "authentication", count: 7 }],
    by_server: [{ server_id: 0, server_name: null, count: 3 }],
    by_agent: [{ agent_id: "004", count: 3 }],
  }, error: null },
  timeline: { data: { bucket: "hour", points: [
    { period: "current", bucket_time: "2026-12-03T18:00:00Z", severity: "10", count: 5 },
    { period: "current", bucket_time: "2026-12-03T18:00:00Z", severity: null, count: 3 },
    { period: "comparison", bucket_time: "2026-12-02T18:00:00Z", severity: "5", count: 4 },
  ] }, error: null },
  rules: { data: [{ rule_id: "5710", description: "Multiple authentication failures", rule_level: 10, count: 5 }], error: null },
  network: { data: { source_ips: [{ value: "192.0.2.4", count: 3 }], destination_ips: [], protocols: [], source_ports: [], destination_ports: [] }, error: null },
  servers: { data: { items: [{ server_id: 0, server_name: null, total: 3, by_severity: [{ severity: "unknown", count: 3 }] }] }, error: null },
  refreshedAt: "2026-12-03T18:15:00Z",
};

export const emptyDashboard: DashboardData = {
  summary: { data: { total: 0, by_severity: [], by_category: [], by_server: [], by_agent: [] }, error: null },
  timeline: { data: { bucket: "hour", points: [] }, error: null },
  rules: { data: [], error: null },
  network: { data: { source_ips: [], destination_ips: [], protocols: [], source_ports: [], destination_ports: [] }, error: null },
  servers: { data: { items: [] }, error: null },
  refreshedAt: "2026-12-03T18:15:00Z",
};

export const eventFixture: EventRecord = {
  event_id: "evt-d5-001", event_time: "2026-12-03T18:00:00Z", agent_id: "004", server_id: 0,
  server_name: null, source: "wazuh", severity: null, rule_id: "5710", rule_level: null,
  rule_description: "Authentication failures observed", event_category: ["authentication", "unknown"],
  source_ip: "192.0.2.4", destination_ip: null, source_port: 54123, destination_port: 443,
  protocol: "tcp", hostname: "edge-04", username: "analyst", location: null, decoder: "json",
  manager: "manager-a", index_name: "wazuh-alerts-4.x-2026.12.03", wazuh_document_id: "wazuh-doc-001",
  raw_event: { timestamp: "2026-12-03T18:00:00Z", rule: { id: "5710" }, data: { srcip: "192.0.2.4" } },
};

export const infrastructureSummaryFixture: InfrastructureSummary = {
  servers_total: 2, servers_enabled: 2, servers_disabled: 0, servers_pending_heartbeat: 1,
  servers_liveness_unknown: 1, sentinel_agents_total: 2, sentinel_agents_pending_heartbeat: 1,
  sentinel_agents_liveness_unknown: 1, sentinel_agents_revoked: 0,
  wazuh_agents_total: null, wazuh_agents_active: null, wazuh_agents_disconnected: null,
  wazuh_counts_observed_at: null,
  operational_state_note: "No existe un umbral de heartbeat configurado: el estado operativo permanece unknown.",
};

export const infrastructureAgentFixture: InfrastructureAgent = {
  id: 8, public_id: "sentinel-agent-008", server_id: 7, server_name: "edge-07", hostname: "edge-07.internal",
  version: "0.2.0", state: "unknown", last_heartbeat_at: "2026-12-03T18:00:00Z",
  last_successful_send_at: null, pending_queue_count: null, revoked_at: null,
  created_at: "2026-12-01T12:00:00Z", collectors: [{ collector: "jsonl", status: "ok", updated_at: "2026-12-03T18:00:00Z" }],
};

export const infrastructureServerFixture: InfrastructureServerDetail = {
  id: 7, name: "edge-07", hostname: "edge-07.internal", environment: "production",
  operating_system: "Ubuntu 24.04", architecture: "x86_64", ip_address: null,
  operating_system_version: null, enabled: true, created_at: "2026-12-01T12:00:00Z",
  operational_state: "unknown", last_heartbeat_at: "2026-12-03T18:00:00Z", sentinel_agent_count: 1,
  sentinel_agent_state: "unknown", sentinel_agents: [infrastructureAgentFixture],
  cpu_percent: null, memory_bytes: null, disk_bytes: null, uptime_seconds: null,
};

export const integrationsFixture: IntegrationStatus[] = [
  { name: "Wazuh", status: "unknown", configured: true, source: "PostgreSQL · WazuhIntegrationState",
    updated_at: "2026-12-03T18:00:00Z", last_sync_at: null, sync_status: "idle", sync_updated_at: null,
    last_error_code: null, message: "Configurada; todavía no hay un estado verificado actual." },
  { name: "Sentinel Agent", status: "unknown", configured: true, source: "PostgreSQL · agents / last_seen_at",
    updated_at: "2026-12-03T18:00:00Z", last_sync_at: null, sync_status: null, sync_updated_at: null,
    last_error_code: null, message: "Agentes registrados; no hay umbral de liveness." },
  ...["Prometheus", "Suricata", "CrowdSec"].map((name): IntegrationStatus => ({ name, status: "not_configured",
    configured: false, source: null, updated_at: null, last_sync_at: null, sync_status: null,
    sync_updated_at: null, last_error_code: null, message: `No existe configuración verificable de ${name}.` })),
];

export const wazuhAgentsFixture: WazuhAgentsResponse = {
  items: [{ id: "007", name: "wazuh-edge", status: "active", version: "4.14.10",
    last_keep_alive: "2026-12-03T17:59:00Z", groups: ["default"], sentinel_server_id: null,
    association_status: "unassociated" }],
  total: 1, offset: 0, limit: 50, api_status: "available", manager_state: "running",
  manager_status: { "wazuh-apid": "running", "wazuh-analysisd": "running" },
  manager_version: "4.14.10", manager_hostname: "sentry", active_count: 1,
  disconnected_count: 0, integration_state: "available", last_sync_at: "2026-12-03T18:00:00Z",
};
