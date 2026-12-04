import { LoginForm } from "../components/login-form";
import { currentUser, infrastructureIntegrations, infrastructureSentinelAgents, infrastructureServerDetail,
  infrastructureServers, infrastructureSummary, infrastructureWazuhAgents, sessionToken } from "../lib/api";
import { InfrastructureExplorer } from "./view";
import { parseInfrastructureQuery } from "./query";

export default async function InfrastructurePage({ searchParams }: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const paramsObject = await searchParams;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(paramsObject)) if (typeof value === "string") params.set(key, value);
  const query = parseInfrastructureQuery(params);
  const session = await currentUser();
  if (session.error) return <main className="connection-error-screen"><div className="connection-error-card">
    <span className="connection-error-icon">!</span><p className="eyebrow">SENTINEL API</p>
    <h1>No se pudo validar la sesión</h1><p>{session.error.message}</p><a className="button button-secondary" href="/infrastructure">Reintentar</a>
  </div></main>;
  if (!session.data) return <LoginForm />;
  const token = await sessionToken();
  if (!token) return <LoginForm />;

  if (query.error) {
    return <InfrastructureExplorer user={session.data} query={query} summary={{ data: null, error: { kind: "validation_error", message: query.error } }}
      servers={{ data: null, error: { kind: "validation_error", message: query.error } }} agents={{ data: null, error: { kind: "validation_error", message: query.error } }}
      integrations={{ data: null, error: { kind: "validation_error", message: query.error } }} detail={null} wazuh={null} />;
  }
  const [summary, servers, agents, integrations, detail, wazuh] = await Promise.all([
    infrastructureSummary(token),
    infrastructureServers(token, { offset: query.offset, limit: query.limit, search: query.search || undefined,
      environment: query.environment || undefined, state: query.state || undefined, sort_by: query.sort_by, sort_order: query.sort_order }),
    infrastructureSentinelAgents(token, { offset: query.agent_offset, limit: query.limit,
      search: query.agent_search || undefined, state: query.agent_state || undefined }),
    infrastructureIntegrations(token),
    query.server_id ? infrastructureServerDetail(token, query.server_id) : Promise.resolve(null),
    query.wazuh ? infrastructureWazuhAgents(token, { offset: query.wazuh_offset, limit: Math.min(query.limit, 100),
      search: query.wazuh_search || undefined, status: query.wazuh_status || undefined }) : Promise.resolve(null),
  ]);
  return <InfrastructureExplorer user={session.data} query={query} summary={summary} servers={servers} agents={agents}
    integrations={integrations} detail={detail} wazuh={wazuh} />;
}
