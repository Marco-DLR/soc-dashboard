export type InfrastructureQuery = {
  offset: number;
  limit: number;
  search: string;
  environment: string;
  state: "" | "pending" | "unknown";
  sort_by: "name" | "hostname" | "created_at" | "id";
  sort_order: "asc" | "desc";
  server_id: number | undefined;
  agent_search: string;
  agent_state: "" | "pending" | "unknown" | "revoked";
  agent_offset: number;
  wazuh: boolean;
  wazuh_offset: number;
  wazuh_search: string;
  wazuh_status: "" | "active" | "disconnected" | "pending" | "never_connected";
  error: string | null;
};

function integer(value: string | null, fallback: number): number | null {
  if (value === null || value === "") return fallback;
  if (!/^\d+$/.test(value)) return null;
  const number = Number(value);
  return Number.isSafeInteger(number) ? number : null;
}

export function parseInfrastructureQuery(params: URLSearchParams): InfrastructureQuery {
  const offset = integer(params.get("offset"), 0);
  const limit = integer(params.get("limit"), 50);
  const serverId = integer(params.get("server_id"), 0);
  const agentOffset = integer(params.get("agent_offset"), 0);
  const wazuhOffset = integer(params.get("wazuh_offset"), 0);
  const stateValue = params.get("state") ?? "";
  const agentStateValue = params.get("agent_state") ?? "";
  const sortValue = params.get("sort_by") ?? "name";
  const orderValue = params.get("sort_order") ?? "asc";
  const wazuhStatusValue = params.get("wazuh_status") ?? "";
  let error: string | null = null;
  if ([offset, limit, serverId, agentOffset, wazuhOffset].some((value) => value === null)) error = "La paginación o el ID indicado no es válido.";
  else if (limit !== null && ![25, 50, 100].includes(limit)) error = "El tamaño de página debe ser 25, 50 o 100.";
  else if (serverId === 0 && params.has("server_id")) error = "El ID de servidor debe ser positivo.";
  else if (offset !== null && offset > 1_000_000 || agentOffset !== null && agentOffset > 1_000_000 || wazuhOffset !== null && wazuhOffset > 1_000_000) error = "El desplazamiento supera el límite permitido.";
  else if (!(["", "pending", "unknown"] as string[]).includes(stateValue)) error = "El estado de servidor no es válido.";
  else if (!(["", "pending", "unknown", "revoked"] as string[]).includes(agentStateValue)) error = "El estado del agente Sentinel no es válido.";
  else if (!(["name", "hostname", "created_at", "id"] as string[]).includes(sortValue)) error = "El criterio de orden no es válido.";
  else if (!(["asc", "desc"] as string[]).includes(orderValue)) error = "La dirección de orden no es válida.";
  else if (!(["", "active", "disconnected", "pending", "never_connected"] as string[]).includes(wazuhStatusValue)) error = "El estado del agente Wazuh no es válido.";

  const search = (params.get("search") ?? "").trim();
  const environment = (params.get("environment") ?? "").trim();
  const agentSearch = (params.get("agent_search") ?? "").trim();
  const wazuhSearch = (params.get("wazuh_search") ?? "").trim();
  if (!error && (search.length > 100 || environment.length > 40 || agentSearch.length > 100 || wazuhSearch.length > 100)) error = "Uno de los términos de búsqueda excede el límite permitido.";
  return {
    offset: offset ?? 0, limit: limit ?? 50, search, environment,
    state: stateValue as InfrastructureQuery["state"], sort_by: sortValue as InfrastructureQuery["sort_by"],
    sort_order: orderValue as InfrastructureQuery["sort_order"], server_id: serverId && serverId > 0 ? serverId : undefined,
    agent_search: agentSearch, agent_state: agentStateValue as InfrastructureQuery["agent_state"],
    agent_offset: agentOffset ?? 0, wazuh: params.get("wazuh") === "1", wazuh_offset: wazuhOffset ?? 0,
    wazuh_search: wazuhSearch, wazuh_status: wazuhStatusValue as InfrastructureQuery["wazuh_status"], error,
  };
}

export function buildInfrastructureHref(query: InfrastructureQuery, updates: Partial<InfrastructureQuery> = {}): string {
  const values = { ...query, ...updates };
  const params = new URLSearchParams();
  for (const key of ["offset", "limit", "search", "environment", "state", "sort_by", "sort_order", "server_id",
    "agent_search", "agent_state", "agent_offset", "wazuh_offset", "wazuh_search", "wazuh_status"] as const) {
    const value = values[key];
    if (value !== undefined && value !== "" && value !== 0) params.set(key, String(value));
  }
  if (values.wazuh) params.set("wazuh", "1");
  const queryString = params.toString();
  return queryString ? `/infrastructure?${queryString}` : "/infrastructure";
}
