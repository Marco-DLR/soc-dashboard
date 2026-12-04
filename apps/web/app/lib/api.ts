import { cookies } from "next/headers";

export type User = {
  id: number;
  username: string;
  role: "viewer" | "responder" | "admin";
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
  last_activity_at?: string | null;
};

export type AdminUser = User;
export type AdminPage<T> = { items: T[]; total: number; offset: number; limit: number };
export type AdminSession = {
  id: string; user_id: number; username: string; created_at: string; expires_at: string;
  last_seen_at: string; revoked_at: string | null; state: "active" | "expired" | "revoked";
};
export type AdminRole = { role: User["role"]; permissions: string[]; description: string };
export type AuditEvent = {
  id: number; occurred_at: string; actor_user_id: number | null; actor_username: string | null;
  action: string; outcome: string; resource_type: string | null; resource_id: string | null;
};

export type DimensionCount = { value: string; count: number };
export type EventSummary = {
  total: number;
  by_severity: DimensionCount[];
  by_category: DimensionCount[];
  by_server: { server_id: number; server_name: string | null; count: number }[];
  by_agent: { agent_id: string; count: number }[];
};
export type TimelinePoint = {
  period: "current" | "comparison";
  bucket_time: string;
  severity: string | null;
  count: number;
};
export type TimelineResponse = { bucket: "hour" | "day"; points: TimelinePoint[] };
export type TopRule = { rule_id: string; description: string | null; rule_level: number | null; count: number };
export type TopValue = { value: string; count: number };
export type TopNetworkResponse = {
  source_ips: TopValue[];
  destination_ips: TopValue[];
  protocols: TopValue[];
  source_ports: TopValue[];
  destination_ports: TopValue[];
};
export type ServerActivity = {
  server_id: number;
  server_name: string | null;
  total: number;
  by_severity: { severity: string; count: number }[];
};
export type ServerActivityResponse = { items: ServerActivity[] };

export type ApiErrorKind = "session_expired" | "forbidden" | "clickhouse_unavailable" | "dependency_unavailable" | "api_unavailable" | "http_error" | "invalid_response" | "cursor_invalid" | "validation_error" | "not_found";
export type ApiError = { kind: ApiErrorKind; message: string };
export type Result<T> = { data: T | null; error: ApiError | null };
export type DashboardData = {
  summary: Result<EventSummary>;
  timeline: Result<TimelineResponse>;
  rules: Result<TopRule[]>;
  network: Result<TopNetworkResponse>;
  servers: Result<ServerActivityResponse>;
  refreshedAt: string;
};

export type EventRecord = {
  event_id: string;
  event_time: string;
  agent_id: string | null;
  server_id: number;
  server_name: string | null;
  source: string;
  severity: string | null;
  rule_id: string | null;
  rule_level: number | null;
  rule_description: string | null;
  event_category: string[] | null;
  source_ip: string | null;
  destination_ip: string | null;
  source_port: number | null;
  destination_port: number | null;
  protocol: string | null;
  hostname: string | null;
  username: string | null;
  location: unknown | null;
  decoder: string | null;
  manager: string | null;
  index_name: string | null;
  wazuh_document_id: string | null;
  raw_event: unknown | null;
};

export type EventPage = { items: EventRecord[]; next_cursor: string | null; page_size: number };
export type EventFilters = {
  date_from: string;
  date_to: string;
  server_id?: string;
  agent_id?: string;
  severity?: string;
  rule_id?: string;
  category?: string;
  source_ip?: string;
  destination_ip?: string;
  protocol?: string;
  search?: string;
};

export type InfrastructureSummary = {
  servers_total: number; servers_enabled: number; servers_disabled: number;
  servers_pending_heartbeat: number; servers_liveness_unknown: number;
  sentinel_agents_total: number; sentinel_agents_pending_heartbeat: number;
  sentinel_agents_liveness_unknown: number; sentinel_agents_revoked: number;
  wazuh_agents_total: number | null; wazuh_agents_active: number | null;
  wazuh_agents_disconnected: number | null; wazuh_counts_observed_at: string | null;
  operational_state_note: string;
};
export type InfrastructureServer = {
  id: number; name: string; hostname: string; environment: string;
  operating_system: string | null; architecture: string | null;
  ip_address: string | null; operating_system_version: string | null;
  enabled: boolean; created_at: string; operational_state: "pending" | "unknown";
  last_heartbeat_at: string | null; sentinel_agent_count: number;
  sentinel_agent_state: "pending" | "unknown" | "revoked";
};
export type InfrastructureAgent = {
  id: number; public_id: string; server_id: number; server_name: string | null; hostname: string | null;
  version: string | null; state: "pending" | "unknown" | "revoked"; last_heartbeat_at: string | null;
  last_successful_send_at: string | null; pending_queue_count: number | null; revoked_at: string | null;
  created_at: string; collectors: { collector: string; status: string; updated_at: string }[];
};
export type InfrastructureServerDetail = InfrastructureServer & {
  sentinel_agents: InfrastructureAgent[]; cpu_percent: number | null;
  memory_bytes: number | null; disk_bytes: number | null; uptime_seconds: number | null;
};
export type InfrastructurePage<T> = { items: T[]; total: number; offset: number; limit: number };
export type IntegrationStatus = {
  name: string; status: "available" | "unavailable" | "unknown" | "not_configured";
  configured: boolean; source: string | null; updated_at: string | null; last_sync_at: string | null;
  sync_status: string | null; sync_updated_at: string | null; last_error_code: string | null; message: string;
};
export type WazuhAgent = {
  id: string; name: string | null; status: string | null; version: string | null;
  last_keep_alive: string | null; groups: string[]; sentinel_server_id: number | null;
  association_status: "unassociated";
};
export type WazuhAgentsResponse = InfrastructurePage<WazuhAgent> & {
  api_status: "available"; manager_state: "running" | "degraded" | "unknown"; manager_status: Record<string, string>; manager_version: string | null;
  manager_hostname: string | null; active_count: number; disconnected_count: number;
  integration_state: string; last_sync_at: string | null;
};

export function apiBase(): URL {
  const value = process.env.SENTINEL_API_INTERNAL_URL ?? "http://127.0.0.1:8000";
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("SENTINEL_API_INTERNAL_URL must be a valid HTTP(S) origin");
  }
  const authority = value.match(/^https?:\/\/([^/?#]*)/i)?.[1] ?? "";
  if (url.username || url.password || authority.includes("@") || value.includes("?") || value.includes("#") || url.pathname !== "/") {
    throw new Error("SENTINEL_API_INTERNAL_URL must be an origin without credentials, query, fragment, or path");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("SENTINEL_API_INTERNAL_URL must use HTTP or HTTPS");
  }
  const loopbackHosts = new Set(["localhost", "127.0.0.1", "[::1]"]);
  const isLoopback = loopbackHosts.has(url.hostname.toLowerCase());
  if (url.protocol === "http:" && (!isLoopback || process.env.NODE_ENV === "production")) {
    throw new Error("SENTINEL_API_INTERNAL_URL must use HTTPS except for loopback during development");
  }
  return url;
}

export function trustedApiOriginHeader(): string {
  const url = apiBase();
  url.protocol = "https:";
  return url.origin;
}

export async function sessionToken(): Promise<string | null> {
  const store = await cookies();
  return store.get("sentinel_session")?.value ?? null;
}

export async function currentUser(): Promise<Result<User>> {
  const token = await sessionToken();
  if (!token) return { data: null, error: null };
  try {
    const response = await fetch(new URL("/api/v1/auth/me", apiBase()), {
      headers: { Cookie: `sentinel_session=${token}` },
      cache: "no-store",
      signal: AbortSignal.timeout(12_000),
    });
    if (response.status === 401) return { data: null, error: null };
    if (response.status === 403) return { data: null, error: { kind: "forbidden", message: "El usuario no tiene permiso para acceder." } };
    if (!response.ok) return { data: null, error: { kind: "http_error", message: `FastAPI respondió con HTTP ${response.status} al validar la sesión.` } };
    try {
      return { data: (await response.json()) as User, error: null };
    } catch {
      return { data: null, error: { kind: "invalid_response", message: "FastAPI devolvió una respuesta no válida." } };
    }
  } catch {
    return { data: null, error: { kind: "api_unavailable", message: "No se pudo contactar FastAPI." } };
  }
}

async function get<T>(path: string, query: URLSearchParams, token: string,
                      options: { unavailableKind?: "clickhouse_unavailable" | "dependency_unavailable"; notFoundMessage?: string } = {}): Promise<Result<T>> {
  try {
    const url = new URL(path, apiBase());
    url.search = query.toString();
    const response = await fetch(url, {
      headers: { Cookie: `sentinel_session=${token}` },
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
    });
    if (response.status === 401) return { data: null, error: { kind: "session_expired", message: "La sesión expiró." } };
    if (response.status === 403) return { data: null, error: { kind: "forbidden", message: "El usuario no tiene permiso para consultar estos datos." } };
    if (response.status === 503) return options.unavailableKind === "dependency_unavailable"
      ? { data: null, error: { kind: "dependency_unavailable", message: "Una dependencia de infraestructura no está disponible." } }
      : { data: null, error: { kind: "clickhouse_unavailable", message: "ClickHouse no está disponible para esta consulta." } };
    if (response.status === 404) return { data: null, error: { kind: "not_found", message: options.notFoundMessage ?? "El evento no existe en el intervalo consultado." } };
    if (response.status === 422) return { data: null, error: query.has("cursor")
      ? { kind: "cursor_invalid", message: "El cursor no es válido o ya no coincide con estos filtros." }
      : { kind: "validation_error", message: "Revisa los filtros y el intervalo indicados." } };
    if (!response.ok) return { data: null, error: { kind: "http_error", message: `La consulta respondió con HTTP ${response.status}.` } };
    try {
      return { data: (await response.json()) as T, error: null };
    } catch {
      return { data: null, error: { kind: "invalid_response", message: "La consulta devolvió una respuesta no válida." } };
    }
  } catch {
    return { data: null, error: { kind: "api_unavailable", message: "No se pudo contactar FastAPI para esta consulta." } };
  }
}

export async function dashboardData(token: string, from: Date, to: Date): Promise<DashboardData> {
  const duration = to.getTime() - from.getTime();
  const comparisonFrom = new Date(from.getTime() - duration);
  const common = new URLSearchParams({ date_from: from.toISOString(), date_to: to.toISOString() });
  const timelineQuery = new URLSearchParams(common);
  timelineQuery.set("compare_from", comparisonFrom.toISOString());
  timelineQuery.set("compare_to", from.toISOString());
  const ruleQuery = new URLSearchParams(common);
  ruleQuery.set("limit", "8");
  ruleQuery.set("sort_by", "count");
  const networkQuery = new URLSearchParams(common);
  networkQuery.set("limit", "8");
  const serverQuery = new URLSearchParams(common);
  serverQuery.set("limit", "8");

  const [summary, timeline, rules, network, servers] = await Promise.all([
    get<EventSummary>("/api/v1/events/summary", common, token),
    get<TimelineResponse>("/api/v1/events/timeline", timelineQuery, token),
    get<TopRule[]>("/api/v1/events/top-rules", ruleQuery, token),
    get<TopNetworkResponse>("/api/v1/events/top-ips", networkQuery, token),
    get<ServerActivityResponse>("/api/v1/events/by-server", serverQuery, token),
  ]);
  return { summary, timeline, rules, network, servers, refreshedAt: new Date().toISOString() };
}

function eventFilterParams(filters: EventFilters): URLSearchParams {
  const params = new URLSearchParams({ date_from: filters.date_from, date_to: filters.date_to });
  for (const key of ["server_id", "agent_id", "severity", "rule_id", "category", "source_ip", "destination_ip", "protocol", "search"] as const) {
    const value = filters[key]?.trim();
    if (value) params.set(key, value);
  }
  return params;
}

export async function searchEventPage(
  token: string,
  filters: EventFilters,
  options: { cursor?: string; sort_order?: "asc" | "desc"; page_size?: number } = {},
): Promise<Result<EventPage>> {
  const query = eventFilterParams(filters);
  query.set("sort_order", options.sort_order ?? "desc");
  if (options.page_size !== undefined) query.set("page_size", String(options.page_size));
  if (options.cursor) query.set("cursor", options.cursor);
  return get<EventPage>("/api/v1/events", query, token);
}

export async function eventSummaryForFilters(token: string, filters: EventFilters): Promise<Result<EventSummary>> {
  return get<EventSummary>("/api/v1/events/summary", eventFilterParams(filters), token);
}

export async function eventDetailForFilters(token: string, eventId: string, filters: EventFilters): Promise<Result<EventRecord>> {
  const encodedId = encodeURIComponent(eventId);
  return get<EventRecord>(`/api/v1/events/${encodedId}`, eventFilterParams(filters), token);
}

function infrastructureQuery(values: Record<string, string | number | boolean | undefined>): URLSearchParams {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== "") query.set(key, String(value));
  }
  return query;
}

export async function infrastructureSummary(token: string): Promise<Result<InfrastructureSummary>> {
  return get("/api/v1/infrastructure/summary", new URLSearchParams(), token, { unavailableKind: "dependency_unavailable" });
}

export async function infrastructureServers(token: string, query: {
  offset?: number; limit?: number; search?: string; environment?: string;
  state?: "pending" | "unknown"; sort_by?: "name" | "hostname" | "created_at" | "id";
  sort_order?: "asc" | "desc";
} = {}): Promise<Result<InfrastructurePage<InfrastructureServer>>> {
  return get("/api/v1/infrastructure/servers", infrastructureQuery(query), token, { unavailableKind: "dependency_unavailable" });
}

export async function infrastructureServerDetail(token: string, serverId: number): Promise<Result<InfrastructureServerDetail>> {
  return get(`/api/v1/infrastructure/servers/${serverId}`, new URLSearchParams(), token, {
    unavailableKind: "dependency_unavailable", notFoundMessage: "El servidor solicitado no existe.",
  });
}

export async function infrastructureSentinelAgents(token: string, query: {
  offset?: number; limit?: number; search?: string; server_id?: number;
  state?: "pending" | "unknown" | "revoked";
} = {}): Promise<Result<InfrastructurePage<InfrastructureAgent>>> {
  return get("/api/v1/infrastructure/agents/sentinel", infrastructureQuery(query), token, { unavailableKind: "dependency_unavailable" });
}

export async function infrastructureWazuhAgents(token: string, query: {
  offset?: number; limit?: number; search?: string;
  status?: "active" | "disconnected" | "pending" | "never_connected";
} = {}): Promise<Result<WazuhAgentsResponse>> {
  return get("/api/v1/infrastructure/agents/wazuh", infrastructureQuery(query), token, { unavailableKind: "dependency_unavailable" });
}

export async function infrastructureIntegrations(token: string): Promise<Result<{ items: IntegrationStatus[] }>> {
  return get("/api/v1/infrastructure/integrations", new URLSearchParams(), token, { unavailableKind: "dependency_unavailable" });
}

export async function administrationUsers(token: string, query: {
  offset?: number; limit?: number; search?: string; role?: User["role"];
  active?: boolean; sort_by?: "username" | "created_at" | "last_login_at";
  sort_order?: "asc" | "desc";
} = {}): Promise<Result<AdminPage<AdminUser>>> {
  return get("/api/v1/administration/users", infrastructureQuery(query), token, { unavailableKind: "dependency_unavailable" });
}

export async function administrationRoles(token: string): Promise<Result<{ items: AdminRole[] }>> {
  return get("/api/v1/administration/roles", new URLSearchParams(), token, { unavailableKind: "dependency_unavailable" });
}

export async function administrationSessions(token: string, query: {
  offset?: number; limit?: number; user_id?: number; state?: AdminSession["state"];
  sort_order?: "asc" | "desc";
} = {}): Promise<Result<AdminPage<AdminSession>>> {
  return get("/api/v1/administration/sessions", infrastructureQuery(query), token, { unavailableKind: "dependency_unavailable" });
}

export async function administrationAudit(token: string, query: {
  offset?: number; limit?: number; since?: string; until?: string; user_id?: number;
  action?: string; outcome?: "success" | "failure" | "expired" | "rejected";
  resource_type?: string; resource_id?: string; sort_order?: "asc" | "desc";
} = {}): Promise<Result<AdminPage<AuditEvent>>> {
  return get("/api/v1/administration/audit", infrastructureQuery(query), token, { unavailableKind: "dependency_unavailable" });
}
