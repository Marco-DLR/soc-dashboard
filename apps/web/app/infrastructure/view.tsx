import Link from "next/link";
import type { ApiError, InfrastructureAgent, InfrastructurePage, InfrastructureServer,
  InfrastructureServerDetail, InfrastructureSummary, IntegrationStatus, Result, User, WazuhAgentsResponse } from "../lib/api";
import { Sidebar } from "../components/sidebar";
import { buildInfrastructureHref, type InfrastructureQuery } from "./query";

const number = (value: number | null | undefined) => value === null || value === undefined ? "—" : new Intl.NumberFormat("es-MX").format(value);
const dateTime = (value: string | null | undefined) => {
  if (!value) return "No disponible";
  const parsed = new Date(value);
  if (!Number.isFinite(parsed.getTime())) return value;
  return new Intl.DateTimeFormat("es-MX", {
    dateStyle: "medium", timeStyle: "short", timeZone: "America/Mexico_City",
  }).format(parsed);
};
const show = (value: string | number | null | undefined) => value === null || value === undefined || value === "" ? "No disponible" : String(value);

function errorTitle(error: ApiError): string {
  if (error.kind === "session_expired") return "Sesión expirada";
  if (error.kind === "forbidden") return "Acceso denegado";
  if (error.kind === "dependency_unavailable") return "Dependencia no disponible";
  if (error.kind === "api_unavailable") return "Error de conexión";
  if (error.kind === "not_found") return "No encontrado";
  return "Consulta no disponible";
}

function DataError({ error }: { error: ApiError }) {
  return <div className="events-alert" role="alert"><span aria-hidden="true">!</span><div><strong>{errorTitle(error)}</strong><p>{error.message}</p>
    {error.kind === "session_expired" && <Link href="/">Volver a iniciar sesión</Link>}</div></div>;
}

function StateBadge({ state }: { state: string }) {
  const labels: Record<string, string> = {
    available: "Disponible · último estado", unavailable: "No disponible · último estado",
    unknown: "Desconocido", pending: "Pendiente", revoked: "Revocado", not_configured: "No configurado",
    active: "Active", disconnected: "Disconnected", never_connected: "Never connected",
    running: "Running", degraded: "Degraded",
  };
  const className = state === "available" || state === "active" ? "infra-state is-available" :
    state === "pending" || state === "unknown" ? "infra-state is-pending" : "infra-state is-muted";
  return <span className={className}>{labels[state] ?? state}</span>;
}

function SummaryCard({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return <article className="infra-summary-card"><span>{label}</span><strong>{value}</strong>{hint && <small>{hint}</small>}</article>;
}

function IntegrationCard({ item }: { item: IntegrationStatus }) {
  return <article className="infra-integration-card"><div className="infra-card-heading"><div><span className="eyebrow">INTEGRACIÓN</span><h3>{item.name}</h3></div><StateBadge state={item.status} /></div>
    <p>{item.message}</p><dl><div><dt>Fuente</dt><dd>{show(item.source)}</dd></div>
      <div><dt>Última actualización</dt><dd>{dateTime(item.updated_at)}</dd></div>
      <div><dt>Última sincronización correcta</dt><dd>{dateTime(item.last_sync_at)}</dd></div>
      {item.sync_status && <div><dt>Sincronización D3</dt><dd>{item.sync_status}</dd></div>}
      {item.last_error_code && <div><dt>Código de error</dt><dd>{item.last_error_code}</dd></div>}
    </dl>
  </article>;
}

function ServerDetailPanel({ detail, error, query }: { detail: InfrastructureServerDetail | null; error: ApiError | null; query: InfrastructureQuery }) {
  const close = buildInfrastructureHref(query, { server_id: undefined });
  return <><Link className="infra-detail-backdrop" href={close} aria-label="Cerrar detalle del servidor" />
    <aside className="infra-detail-panel" aria-label="Detalle del servidor" role="dialog" aria-modal="true">
      <header className="infra-detail-header"><div><span className="eyebrow">INFRASTRUCTURE</span><h2>Detalle del servidor</h2></div><Link href={close} className="event-detail-close" aria-label="Cerrar detalle">×</Link></header>
      {error && <DataError error={error} />}
      {detail && <>
        <section className="infra-detail-section"><h3>Información general</h3><dl>
          <div><dt>Nombre</dt><dd>{detail.name}</dd></div><div><dt>Hostname</dt><dd>{detail.hostname}</dd></div>
          <div><dt>Identificador</dt><dd>{detail.id}</dd></div><div><dt>IP</dt><dd>{show(detail.ip_address)}</dd></div>
          <div><dt>Sistema operativo</dt><dd>{show(detail.operating_system)}</dd></div><div><dt>Versión de SO</dt><dd>{show(detail.operating_system_version)}</dd></div>
          <div><dt>Arquitectura</dt><dd>{show(detail.architecture)}</dd></div><div><dt>Entorno</dt><dd>{detail.environment}</dd></div>
          <div><dt>Registro</dt><dd>{dateTime(detail.created_at)}</dd></div><div><dt>Configuración Sentinel</dt><dd>{detail.enabled ? "Habilitado" : "Deshabilitado"}</dd></div>
          <div><dt>Estado operativo</dt><dd><StateBadge state={detail.operational_state} /></dd></div><div><dt>Último heartbeat</dt><dd>{dateTime(detail.last_heartbeat_at)}</dd></div>
        </dl></section>
        <section className="infra-detail-section"><h3>Agentes Sentinel</h3>{detail.sentinel_agents.length ? detail.sentinel_agents.map((agent) => <article className="infra-agent-detail" key={agent.id}>
          <strong>{agent.public_id}</strong><StateBadge state={agent.state} /><dl><div><dt>Versión</dt><dd>{show(agent.version)}</dd></div>
            <div><dt>Heartbeat</dt><dd>{dateTime(agent.last_heartbeat_at)}</dd></div><div><dt>Último envío exitoso</dt><dd>{dateTime(agent.last_successful_send_at)}</dd></div>
            <div><dt>Elementos pendientes</dt><dd>{show(agent.pending_queue_count)}</dd></div><div><dt>Revocado</dt><dd>{dateTime(agent.revoked_at)}</dd></div>
          </dl><div className="infra-collectors">{agent.collectors.length ? agent.collectors.map((collector) => <span key={collector.collector}>{collector.collector}: {collector.status} · {dateTime(collector.updated_at)}</span>) : <span>Sin estados de collectors almacenados.</span>}</div>
        </article>) : <p className="infra-no-data">No hay agentes Sentinel asociados por la relación explícita de PostgreSQL.</p>}</section>
        <section className="infra-detail-section"><h3>Recursos</h3><dl><div><dt>CPU</dt><dd>{show(detail.cpu_percent)}</dd></div>
          <div><dt>Memoria</dt><dd>{show(detail.memory_bytes)}</dd></div><div><dt>Disco</dt><dd>{show(detail.disk_bytes)}</dd></div><div><dt>Uptime</dt><dd>{show(detail.uptime_seconds)}</dd></div></dl>
          <p className="infra-no-data">Estas métricas no se recopilan en el modelo actual.</p></section>
      </>}
    </aside></>;
}

export function InfrastructureExplorer({ user, query, summary, servers, agents, integrations, detail, wazuh }: {
  user: User; query: InfrastructureQuery; summary: Result<InfrastructureSummary>;
  servers: Result<InfrastructurePage<InfrastructureServer>>; agents: Result<InfrastructurePage<InfrastructureAgent>>;
  integrations: Result<{ items: IntegrationStatus[] }>; detail: Result<InfrastructureServerDetail> | null;
  wazuh: Result<WazuhAgentsResponse> | null;
}) {
  const summaryData = summary.data;
  const serverData = servers.data;
  const agentData = agents.data;
  const integrationData = integrations.data;
  const integrationsAvailable = integrationData?.items.filter((item) => item.status === "available").length;
  const activeQueries = [summary, servers, agents, integrations, ...(detail ? [detail] : []), ...(wazuh ? [wazuh] : [])];
  const activeFailures = activeQueries.filter((item) => item.error);
  const activeSuccesses = activeQueries.filter((item) => item.data !== null).length;
  const hasFailure = activeFailures.length > 0;
  const serverNext = serverData && query.offset + query.limit < serverData.total;
  const agentNext = agentData && query.agent_offset + query.limit < agentData.total;
  const wazuhNext = wazuh?.data && query.wazuh_offset + query.limit < wazuh.data.total;

  return <div className="app-shell"><Sidebar user={user} />
    <main className="main-area infra-main">
      <header className="infra-heading"><div><div className="breadcrumb"><span>Sentinel</span><span className="breadcrumb-sep">/</span><strong>Infrastructure</strong></div>
        <h1>Infrastructure &amp; Servers</h1><p>Inventario operativo respaldado por PostgreSQL y estado registrado de integraciones.</p></div>
        <div className="infra-status-line"><span className="status-dot" /> FastAPI respondió a la sesión <StateBadge state={hasFailure ? "unavailable" : "available"} />
          {hasFailure && <span className="infra-degraded">Consultas parciales · {activeSuccesses}/{activeQueries.length} disponibles</span>}</div>
      </header>
      {query.error && <p className="events-validation-error" role="alert">{query.error}</p>}

      <section className="infra-summary-grid" aria-label="Resumen de infraestructura">
        <SummaryCard label="Servidores registrados" value={number(summaryData?.servers_total)} hint="Registros de inventario" />
        <SummaryCard label="Habilitados en inventario" value={number(summaryData?.servers_enabled)} hint="Estado administrativo, no liveness" />
        <SummaryCard label="Sin heartbeat" value={number(summaryData?.servers_pending_heartbeat)} hint="Pendientes o sin agente activo" />
        <SummaryCard label="Liveness desconocido" value={number(summaryData?.servers_liveness_unknown)} hint="Sin umbral de expiración configurado" />
        <SummaryCard label="Agentes Sentinel" value={number(summaryData?.sentinel_agents_total)} hint={`${number(summaryData?.sentinel_agents_revoked)} revocados`} />
        <SummaryCard label="Integraciones con estado disponible" value={number(integrationsAvailable)} hint="Último estado registrado, no garantía actual" />
      </section>
      {summary.error && <DataError error={summary.error} />}
      <p className="infra-state-note">{summaryData?.operational_state_note ?? "Sin umbral de heartbeat definido; no se infiere online/offline."}</p>

      <section className="infra-panel"><div className="infra-section-heading"><div><span className="eyebrow">INVENTARIO SENTINEL</span><h2>Servidores</h2></div>
        <span>{serverData ? `${number(serverData.total)} registrados` : "Conteo no disponible"}</span></div>
        <form action="/infrastructure" method="get" className="infra-filter-form">
          <label>Buscar servidor<input name="search" maxLength={100} defaultValue={query.search} placeholder="Nombre o hostname" /></label>
          <label>Entorno<input name="environment" maxLength={40} defaultValue={query.environment} placeholder="production, staging…" /></label>
          <label>Estado reportable<select name="state" defaultValue={query.state}><option value="">Todos</option><option value="pending">Pending · sin heartbeat</option><option value="unknown">Unknown · liveness no calculada</option></select></label>
          <label>Ordenar por<select name="sort_by" defaultValue={query.sort_by}><option value="name">Nombre</option><option value="hostname">Hostname</option><option value="created_at">Fecha de registro</option><option value="id">Identificador</option></select></label>
          <label>Dirección<select name="sort_order" defaultValue={query.sort_order}><option value="asc">Ascendente</option><option value="desc">Descendente</option></select></label>
          <label>Por página<select name="limit" defaultValue={query.limit}><option value="25">25</option><option value="50">50</option><option value="100">100</option></select></label>
          <button className="button button-primary" type="submit">Aplicar</button><Link className="button button-secondary" href="/infrastructure">Limpiar</Link>
        </form>
        {servers.error && <DataError error={servers.error} />}
        {serverData && !serverData.items.length && <div className="infra-empty">No hay servidores que coincidan con estos filtros.</div>}
        {serverData && serverData.items.length > 0 && <div className="infra-table-scroll"><table className="infra-table"><thead><tr><th>Servidor</th><th>Hostname</th><th>ID</th><th>IP</th><th>Sistema operativo</th><th>Estado operativo</th><th>Heartbeat</th><th>Agente Sentinel</th></tr></thead>
          <tbody>{serverData.items.map((server) => <tr key={server.id}>
            <td><Link href={buildInfrastructureHref(query, { server_id: server.id })}>{server.name}</Link><small>{server.environment}</small></td>
            <td>{server.hostname}</td><td>{server.id}</td><td>{show(server.ip_address)}</td>
            <td>{[server.operating_system, server.operating_system_version].filter(Boolean).join(" · ") || "No disponible"}</td>
            <td><StateBadge state={server.operational_state} />{!server.enabled && <small>Configuración deshabilitada</small>}</td>
            <td>{dateTime(server.last_heartbeat_at)}</td><td><StateBadge state={server.sentinel_agent_state} /> <small>{server.sentinel_agent_count}</small></td>
          </tr>)}</tbody></table></div>}
        {serverData && <div className="infra-pagination"><span>{serverData.total ? `${query.offset + 1}–${Math.min(query.offset + serverData.items.length, serverData.total)} de ${serverData.total}` : "0 resultados"}</span>
          {query.offset > 0 && <Link className="button button-secondary" href={buildInfrastructureHref(query, { offset: Math.max(0, query.offset - query.limit), server_id: undefined })}>Anterior</Link>}
          {serverNext && <Link className="button button-secondary" href={buildInfrastructureHref(query, { offset: query.offset + query.limit, server_id: undefined })}>Siguiente</Link>}
        </div>}
      </section>

      <section className="infra-panel"><div className="infra-section-heading"><div><span className="eyebrow">AGENTES</span><h2>Sentinel Agent</h2></div>
        <span>{agentData ? `${number(agentData.total)} registrados` : "Conteo no disponible"}</span></div>
        <form action="/infrastructure" method="get" className="infra-filter-form infra-agent-filter">
          <label>Buscar agente/servidor<input name="agent_search" maxLength={100} defaultValue={query.agent_search} placeholder="ID, nombre o hostname" /></label>
          <label>Estado<select name="agent_state" defaultValue={query.agent_state}><option value="">Todos</option><option value="pending">Pending · sin heartbeat</option><option value="unknown">Unknown · heartbeat observado</option><option value="revoked">Revocado</option></select></label>
          <label>Por página<select name="limit" defaultValue={query.limit}><option value="25">25</option><option value="50">50</option><option value="100">100</option></select></label>
          <button className="button button-primary" type="submit">Aplicar</button><Link className="button button-secondary" href="/infrastructure">Limpiar</Link>
        </form>
        {agents.error && <DataError error={agents.error} />}
        {agentData && agentData.items.length === 0 && <div className="infra-empty">No hay agentes Sentinel que coincidan con estos filtros.</div>}
        {agentData && agentData.items.length > 0 && <div className="infra-table-scroll"><table className="infra-table"><thead><tr><th>Agent ID</th><th>Servidor asociado</th><th>Hostname</th><th>Versión</th><th>Estado</th><th>Último heartbeat</th><th>Envío exitoso</th></tr></thead>
          <tbody>{agentData.items.map((agent) => <tr key={agent.id}><td><code>{agent.public_id}</code></td><td>{agent.server_name ?? `Servidor #${agent.server_id}`}</td><td>{show(agent.hostname)}</td><td>{show(agent.version)}</td><td><StateBadge state={agent.state} /></td><td>{dateTime(agent.last_heartbeat_at)}</td><td>{dateTime(agent.last_successful_send_at)}</td></tr>)}</tbody></table></div>}
        {agentData && <div className="infra-pagination"><span>{agentData.total} agentes</span>{query.agent_offset > 0 && <Link className="button button-secondary" href={buildInfrastructureHref(query, { agent_offset: Math.max(0, query.agent_offset - query.limit) })}>Anterior</Link>}
          {agentNext && <Link className="button button-secondary" href={buildInfrastructureHref(query, { agent_offset: query.agent_offset + query.limit })}>Siguiente</Link>}</div>}
      </section>

      <section className="infra-panel"><div className="infra-section-heading"><div><span className="eyebrow">INTEGRACIONES</span><h2>Estado y sincronización</h2></div>
        <span>Estados con fuente verificable</span></div>
        {integrations.error && <DataError error={integrations.error} />}
        {integrationData && <div className="infra-integration-grid">{integrationData.items.map((item) => <IntegrationCard key={item.name} item={item} />)}</div>}
      </section>

      <section className="infra-panel"><div className="infra-section-heading"><div><span className="eyebrow">WAZUH D1</span><h2>Manager y agentes Wazuh</h2></div>
        {!query.wazuh && <Link className="button button-secondary" href={buildInfrastructureHref(query, { wazuh: true, wazuh_offset: 0 })}>Consultar estado actual de Wazuh</Link>}
      </div>
        {!query.wazuh && <p className="infra-no-data">La consulta al Manager se realiza bajo demanda. El estado anterior, si existe, aparece en la tarjeta de integraciones; cargar esta sección consulta solo endpoints GET de Wazuh.</p>}
        {wazuh?.error && <DataError error={wazuh.error} />}
        {wazuh?.data && <>
          <div className="infra-wazuh-status"><div><span>Conexión API</span><StateBadge state={wazuh.data.api_status} /></div>
            <div><span>Estado del Manager</span><StateBadge state={wazuh.data.manager_state} /><strong>{show(wazuh.data.manager_hostname)}</strong><small>Versión {show(wazuh.data.manager_version)}</small></div>
            <div><span>Estado de integración API D1</span><StateBadge state={wazuh.data.integration_state} /><small>{dateTime(wazuh.data.last_sync_at)}</small></div>
            <div><span>Agentes activos</span><strong>{number(wazuh.data.active_count)}</strong></div>
            <div><span>Agentes desconectados</span><strong>{number(wazuh.data.disconnected_count)}</strong></div>
          </div>
          <div className="infra-daemons"><strong>Daemons del Manager</strong>{Object.keys(wazuh.data.manager_status).length ? Object.entries(wazuh.data.manager_status).map(([name, state]) => <span key={name}>{name}: {state}</span>) : <span>Estado de daemons no disponible.</span>}</div>
          <form action="/infrastructure" method="get" className="infra-filter-form infra-wazuh-filter"><input type="hidden" name="wazuh" value="1" />
            <label>Buscar agente<input name="wazuh_search" maxLength={100} defaultValue={query.wazuh_search} placeholder="ID o nombre" /></label>
            <label>Estado<select name="wazuh_status" defaultValue={query.wazuh_status}><option value="">Todos</option><option value="active">Active</option><option value="disconnected">Disconnected</option><option value="pending">Pending</option><option value="never_connected">Never connected</option></select></label>
            <label>Por página<select name="limit" defaultValue={query.limit}><option value="25">25</option><option value="50">50</option><option value="100">100</option></select></label>
            <button className="button button-primary" type="submit">Aplicar</button>
          </form>
          {!wazuh.data.items.length && <div className="infra-empty">La consulta no devolvió agentes Wazuh para este filtro.</div>}
          {!!wazuh.data.items.length && <div className="infra-table-scroll"><table className="infra-table"><thead><tr><th>ID Wazuh</th><th>Nombre</th><th>Estado</th><th>Versión</th><th>Última conexión</th><th>Grupo</th><th>Asociación Sentinel</th></tr></thead><tbody>
            {wazuh.data.items.map((agent) => <tr key={agent.id}><td><code>{agent.id}</code></td><td>{show(agent.name)}</td><td><StateBadge state={agent.status ?? "unknown"} /></td>
              <td>{show(agent.version)}</td><td>{show(agent.last_keep_alive)}</td><td>{agent.groups.length ? agent.groups.join(", ") : "No disponible"}</td><td>Sin asociar</td></tr>)}
          </tbody></table></div>}
          <div className="infra-pagination"><span>{wazuh.data.total} agentes reportados por Wazuh</span>
            {query.wazuh_offset > 0 && <Link className="button button-secondary" href={buildInfrastructureHref(query, { wazuh_offset: Math.max(0, query.wazuh_offset - query.limit) })}>Anterior</Link>}
            {wazuhNext && <Link className="button button-secondary" href={buildInfrastructureHref(query, { wazuh_offset: query.wazuh_offset + query.limit })}>Siguiente</Link>}
          </div>
        </>}
      </section>

      <footer className="infra-footer">Las relaciones Wazuh↔Sentinel solo se mostrarían con un vínculo explícito persistido. No se asocian por hostname, nombre o IP. Los eventos Wazuh con server_id=0 permanecen sin asociar.</footer>
    </main>
    {query.server_id && <ServerDetailPanel detail={detail?.data ?? null} error={detail?.error ?? null} query={query} />}
  </div>;
}
