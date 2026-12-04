import Link from "next/link";
import type { ApiError, EventPage, EventRecord, EventSummary, Result, User } from "../lib/api";
import { Sidebar } from "../components/sidebar";
import { severityColor } from "../components/charts";
import { EventDetailPanel } from "./event-detail";
import { buildEventsHref, type EventExplorerQuery, type EventFormValues } from "./query";

const countFormat = new Intl.NumberFormat("es-MX");
const dateFormat = new Intl.DateTimeFormat("es-MX", {
  year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZone: "America/Mexico_City",
});
const display = (value: string | number | null | undefined) => value === null || value === undefined || value === "" ? "—" : String(value);
const severityName = (value: string | null) => !value || value.toLowerCase() === "unknown" ? "Sin severidad" : `Nivel ${value}`;

function getActiveFilterCount(form: EventFormValues): number {
  return [form.server_id, form.agent_id, form.severity, form.rule_id, form.category, form.source_ip,
    form.destination_ip, form.protocol, form.search].filter(Boolean).length + (form.sort_order === "asc" ? 1 : 0);
}

function QueryError({ error }: { error: ApiError }) {
  return <div className="events-alert" role="alert"><span aria-hidden="true">!</span><div>
    <strong>{error.kind === "session_expired" ? "Sesión expirada" : error.kind === "forbidden" ? "Acceso denegado" : error.kind === "clickhouse_unavailable" ? "ClickHouse no disponible" : error.kind === "cursor_invalid" ? "Cursor inválido" : error.kind === "api_unavailable" ? "Error de conexión" : "Consulta no disponible"}</strong>
    <p>{error.message}</p>
    {error.kind === "session_expired" && <Link href="/">Volver a iniciar sesión</Link>}
  </div></div>;
}

function eventUrl(form: EventFormValues, cursor: string | undefined, eventId: string): string {
  return buildEventsHref(form, { cursor, eventId });
}

export function EventExplorer({
  user, query, page, summary, detail,
}: {
  user: User;
  query: EventExplorerQuery;
  page: Result<EventPage>;
  summary: Result<EventSummary>;
  detail: Result<EventRecord> | null;
}) {
  const activeQueries = detail ? [page, summary, detail] : [page, summary];
  const successfulQueries = activeQueries.filter((result) => result.data !== null).length;
  const hasQueryFailure = activeQueries.some((result) => result.error !== null);
  const clickHouseUnavailable = [page, summary, detail].some((result) => result?.error?.kind === "clickhouse_unavailable");
  const total = summary.data?.total;
  const shown = page.data?.items.length ?? 0;
  const activeFilters = getActiveFilterCount(query.form);
  const firstPageHref = buildEventsHref(query.form, { eventId: query.eventId });
  const clearHref = "/events";

  return <div className="app-shell">
    <Sidebar user={user} />
    <main className="main-area events-main">
      <header className="events-heading">
        <div><div className="breadcrumb"><span>Sentinel</span><span className="breadcrumb-sep">/</span><strong>Events</strong></div>
          <h1>Explorador de eventos</h1><p>Investiga alertas originales con filtros combinables y paginación por cursor.</p></div>
        <div className="events-connectivity"><span className="status-dot" /> FastAPI respondió a la sesión
          <span className={`events-query-status${hasQueryFailure ? " is-degraded" : ""}`}>{hasQueryFailure ? `Consultas degradadas · ${successfulQueries}/${activeQueries.length}` : "Consultas disponibles"}</span>
          {clickHouseUnavailable && <span className="events-query-status is-degraded">ClickHouse no disponible</span>}
        </div>
      </header>

      <section className="events-toolbar">
        <div><span className="eyebrow">RESULTADOS DEL INTERVALO</span>
          <strong className="events-total">{total === undefined ? page.data ? countFormat.format(shown) : "—" : countFormat.format(total)}</strong>
          <span>{total === undefined ? page.data ? `eventos en esta página de ${page.data.page_size}` : "total no disponible" : `eventos lógicos · mostrando ${countFormat.format(shown)}`}</span>
          {summary.error && <small className="events-inline-warning">Total no disponible: {summary.error.message}</small>}
        </div>
        <div className="events-filter-count"><span className="filter-count-icon">⌕</span><strong>{activeFilters}</strong><span>filtros adicionales</span></div>
      </section>

      <form action="/events" method="get" className="event-filter-panel">
        <div className="event-filter-heading"><div><span className="eyebrow">BÚSQUEDA</span><h2>Filtros de consulta</h2></div><span>La búsqueda reinicia el cursor y conserva el rango local indicado.</span></div>
        <div className="event-filter-grid">
          <label className="filter-field"><span>Desde · hora CDMX</span><input type="datetime-local" name="date_from" required defaultValue={query.form.date_from} /></label>
          <label className="filter-field"><span>Hasta · hora CDMX</span><input type="datetime-local" name="date_to" required defaultValue={query.form.date_to} /></label>
          <label className="filter-field"><span>ID de servidor</span><input type="number" name="server_id" min="0" step="1" placeholder="Incluye 0 sin asociar" defaultValue={query.form.server_id} /></label>
          <label className="filter-field"><span>ID de agente</span><input name="agent_id" maxLength={64} placeholder="ID exacto" defaultValue={query.form.agent_id} /></label>
          <label className="filter-field"><span>Severidad exacta</span><input name="severity" maxLength={20} pattern="[A-Za-z0-9_-]+" placeholder="Ej. 10" defaultValue={query.form.severity} /><small>Usa el valor persistido; “Sin severidad” se muestra aparte.</small></label>
          <label className="filter-field"><span>ID de regla</span><input name="rule_id" maxLength={64} placeholder="ID exacto" defaultValue={query.form.rule_id} /></label>
          <label className="filter-field"><span>Categoría</span><input name="category" maxLength={120} placeholder="Categoría exacta" defaultValue={query.form.category} /></label>
          <label className="filter-field"><span>IP de origen</span><input name="source_ip" maxLength={64} placeholder="IPv4 o IPv6" defaultValue={query.form.source_ip} /></label>
          <label className="filter-field"><span>IP de destino</span><input name="destination_ip" maxLength={64} placeholder="IPv4 o IPv6" defaultValue={query.form.destination_ip} /></label>
          <label className="filter-field"><span>Protocolo</span><input name="protocol" maxLength={24} pattern="[A-Za-z0-9_-]+" placeholder="Ej. tcp" defaultValue={query.form.protocol} /></label>
          <label className="filter-field filter-search"><span>Búsqueda por texto</span><input name="search" minLength={3} maxLength={100} placeholder="Busca en el payload (3–100 caracteres)" defaultValue={query.form.search} /></label>
          <label className="filter-field"><span>Orden cronológico</span><select name="sort_order" defaultValue={query.form.sort_order}><option value="desc">Más recientes primero</option><option value="asc">Más antiguos primero</option></select></label>
        </div>
        {query.error && <p className="events-validation-error" role="alert">{query.error}</p>}
        <div className="event-filter-actions"><button className="button button-primary" type="submit">Aplicar filtros</button><Link className="button button-secondary" href={clearHref}>Limpiar filtros</Link>
          {query.cursor && <Link className="button button-secondary" href={firstPageHref}>Primera página</Link>}
          <span className="filter-time-note">Fechas enviadas a FastAPI en UTC.</span></div>
      </form>

      {page.error && <QueryError error={page.error} />}
      {page.data && page.data.items.length === 0 && <section className="events-empty"><span>⌁</span><h2>Sin resultados</h2><p>No hay eventos para este intervalo y combinación de filtros.</p></section>}

      {page.data && page.data.items.length > 0 && <section className="event-results-panel" aria-label="Resultados de eventos">
        <div className="event-results-heading"><div><h2>Eventos</h2><span>Ordenados por fecha {query.form.sort_order === "desc" ? "descendente" : "ascendente"} · tamaño de página {page.data.page_size}</span></div>
          <span className="results-range">{countFormat.format(shown)} en esta página{total !== undefined ? ` de ${countFormat.format(total)}` : ""}</span></div>
        <div className="events-table-scroll"><table className="events-table" aria-label="Resultados de eventos"><thead><tr>
          <th>Fecha y hora</th><th>Identificador</th><th>Severidad</th><th>Regla / descripción</th><th>Servidor</th><th>Agente</th><th>Categoría</th><th>IP origen</th><th>IP destino</th>
        </tr></thead><tbody>
          {page.data.items.map((event) => <tr key={`${event.server_id}-${event.source}-${event.event_id}`} className={query.eventId === event.event_id ? "event-row-selected" : ""}>
            <td><Link href={eventUrl(query.form, query.cursor, event.event_id)} aria-label={`Abrir detalle del evento ${event.event_id}`} className="event-row-link">{dateFormat.format(new Date(event.event_time))}</Link></td>
            <td><Link href={eventUrl(query.form, query.cursor, event.event_id)} className="event-id-link"><code>{event.event_id}</code></Link></td>
            <td><span className={`event-severity${!event.severity || event.severity === "unknown" ? " is-unknown" : ""}`}><i style={{ backgroundColor: severityColor(event.severity || "unknown") }} />{severityName(event.severity)}</span></td>
            <td className="event-rule-cell"><Link href={eventUrl(query.form, query.cursor, event.event_id)} className="event-rule-link"><strong>{display(event.rule_id)}</strong><span title={event.rule_description ?? undefined}>{display(event.rule_description)}</span></Link></td>
            <td>{event.server_id === 0 ? <span className="unassociated-label">Sin asociar · 0</span> : display(event.server_name ?? `Servidor #${event.server_id}`)}</td>
            <td><span>{display(event.hostname ?? event.agent_id)}</span>{event.hostname && event.agent_id && <small className="table-secondary">ID {event.agent_id}</small>}</td>
            <td>{event.event_category?.length ? event.event_category.map((category) => <span key={category} className={`event-category${category.toLowerCase() === "unknown" ? " is-unknown" : ""}`}>{category.toLowerCase() === "unknown" ? "Sin categoría" : category}</span>) : "—"}</td>
            <td><span className="event-ip">{display(event.source_ip)}</span></td><td><span className="event-ip">{display(event.destination_ip)}</span></td>
          </tr>)}
        </tbody></table></div>
        <div className="event-pagination"><span>{query.cursor ? "Página posterior · cursor keyset" : "Primera página"} · no se usa offset</span>
          {page.data.next_cursor && <Link className="button button-secondary" href={buildEventsHref(query.form, { cursor: page.data.next_cursor })}>Siguiente página <span aria-hidden="true">→</span></Link>}
        </div>
      </section>}

      {summary.error && !page.error && <div className="events-alert events-partial" role="status"><span aria-hidden="true">!</span><div><strong>Resultado parcial</strong><p>La lista está disponible; el total lógico no se pudo consultar. {summary.error.message}</p></div></div>}
      <footer className="events-footer">Las IP se muestran como actividad observada, sin clasificación de reputación. `server_id=0` no se asocia por nombre de agente.</footer>
    </main>
    {query.eventId && <EventDetailPanel event={detail?.data ?? null} error={detail?.error ?? null} form={query.form} cursor={query.cursor} />}
  </div>;
}
