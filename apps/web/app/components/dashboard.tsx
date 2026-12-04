import type { ApiError, DashboardData, User } from "../lib/api";
import { LiveClock } from "./live-clock";
import { Sidebar } from "./sidebar";
import { SeverityDonut, severityColor, TimelineChart } from "./charts";
import type { DimensionCount } from "../lib/api";
import { logoutAction } from "../actions";

type Range = "24h" | "7d" | "30d";
const number = (value: number) => new Intl.NumberFormat("es-MX").format(value);
const severityLabel = (value: string) => value.toLowerCase() === "unknown" ? "Sin severidad" : `Nivel ${value}`;
const dateTime = (value: string) => new Intl.DateTimeFormat("es-MX", {
  day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "America/Mexico_City",
}).format(new Date(value));

function DataError({ error }: { error: ApiError | null }) {
  return <div className="panel-error"><span className="error-mark">!</span><span>{error?.message ?? "Consulta no disponible."}</span></div>;
}

function SectionHeader({ eyebrow, title, detail }: { eyebrow?: string; title: string; detail?: string }) {
  return <div className="section-heading"><div>{eyebrow && <span className="eyebrow">{eyebrow}</span>}<h2>{title}</h2></div>{detail && <span className="section-detail">{detail}</span>}</div>;
}

function DistributionRows({ items, label = severityLabel }: { items: DimensionCount[]; label?: (value: string) => string }) {
  const total = items.reduce((sum, item) => sum + item.count, 0);
  if (!items.length) return <div className="empty-inline">Sin categorías en este intervalo.</div>;
  return <div className="distribution-rows">{[...items].sort((a, b) => b.count - a.count).slice(0, 5).map((item) => (
    <div className="distribution-row" key={item.value}>
      <div className="distribution-meta"><span><i style={{ backgroundColor: severityColor(item.value) }} />{label(item.value)}</span><strong>{number(item.count)}</strong></div>
      <div className="meter"><span style={{ width: `${total ? Math.max(3, (item.count / total) * 100) : 0}%`, backgroundColor: severityColor(item.value) }} /></div>
    </div>
  ))}</div>;
}

function VolumeChange({ data, currentTotal }: { data: DashboardData["timeline"]; currentTotal: number }) {
  if (!data.data) return <span className="kpi-subtle">Comparación no disponible</span>;
  const previous = data.data.points.filter((point) => point.period === "comparison").reduce((sum, point) => sum + point.count, 0);
  if (previous === 0) return <span className="kpi-subtle">Sin actividad anterior comparable</span>;
  const change = ((currentTotal - previous) / previous) * 100;
  const formatted = `${change > 0 ? "+" : ""}${change.toFixed(1)}%`;
  return <span className={`change-pill${change > 0 ? " change-up" : change < 0 ? " change-down" : ""}`}>
    <span aria-hidden="true">{change > 0 ? "↗" : change < 0 ? "↘" : "→"}</span> {formatted} vs periodo anterior
  </span>;
}

export function Dashboard({ user, data, from, to, range }: { user: User; data: DashboardData; from: Date; to: Date; range: Range }) {
  const summary = data.summary.data;
  const knownSeverity = summary?.by_severity.filter((item) => item.value.toLowerCase() !== "unknown") ?? [];
  const unknownCount = summary?.by_severity.find((item) => item.value.toLowerCase() === "unknown")?.count ?? 0;
  const topSeverity = [...knownSeverity].sort((a, b) => b.count - a.count).slice(0, 2);
  const kpis = [
    { label: "Eventos en el intervalo", value: summary ? number(summary.total) : "—", note: summary ? <VolumeChange data={data.timeline} currentTotal={summary.total} /> : null, icon: "⌁", style: "kpi-main" },
    { label: "Sin severidad conocida", value: summary ? number(unknownCount) : "—", note: <span className="kpi-subtle">Nivel no informado por el evento</span>, icon: "◌", style: "kpi-unknown" },
    ...topSeverity.map((item, index) => ({
      label: severityLabel(item.value), value: number(item.count),
      note: <span className="kpi-subtle">Distribución reportada por la API</span>, icon: index === 0 ? "◈" : "◇", style: "kpi-level",
    })),
  ];
  const categories = summary?.by_category ?? [];
  const networkItems = data.network.data ? [
    ...data.network.data.source_ips.map((item) => ({ ...item, direction: "Origen" })),
    ...data.network.data.destination_ips.map((item) => ({ ...item, direction: "Destino" })),
  ].sort((a, b) => b.count - a.count).slice(0, 8) : [];
  const refreshLabel = dateTime(data.refreshedAt);
  const queryResults = [data.summary, data.timeline, data.rules, data.network, data.servers];
  const successfulQueries = queryResults.filter((result) => result.data !== null).length;
  const failedQueries = queryResults.filter((result) => result.error !== null);
  const clickHouseDown = failedQueries.some((result) => result.error?.kind === "clickhouse_unavailable");
  const queryState = failedQueries.length === 0 ? "Consultas disponibles" : successfulQueries === 0 ? "Consultas no disponibles" : `Consultas degradadas · ${successfulQueries}/${queryResults.length} correctas`;

  return <div className="app-shell">
    <Sidebar user={user} />
    <main className="main-area">
      <header className="topbar">
        <div className="topbar-left"><div className="breadcrumb"><span>Sentinel</span><span className="breadcrumb-sep">/</span><strong>Overview</strong></div>
          <h1>Security overview</h1>
          <p className="topbar-subtitle">Visibilidad de eventos y actividad de seguridad</p>
        </div>
        <div className="topbar-right">
          <div className="clock-block"><span>HORA LOCAL</span><LiveClock /></div>
          <span className="topbar-divider" />
          <div className="user-menu"><span className="user-avatar">{user.username.slice(0, 1).toUpperCase()}</span>
            <span className="user-info"><strong>{user.username}</strong><small>{user.role}</small></span>
            <form action={logoutAction}><button className="icon-button logout-button" type="submit" aria-label="Cerrar sesión" title="Cerrar sesión">↪</button></form>
          </div>
        </div>
      </header>

      <section className="toolbar" aria-label="Filtros del dashboard">
        <div className={`connection-state${failedQueries.length ? " connection-degraded" : ""}`}>
          <span className="status-dot" /><span>FastAPI disponible</span><i /><span className="connection-detail">{queryState}</span>
          {clickHouseDown && <><i /><span className="connection-detail connection-error-label">ClickHouse no disponible</span></>}
        </div>
        <div className="toolbar-actions">
          <span className="refreshed-label">Datos consultados <strong>{refreshLabel}</strong></span>
          <form action="/" method="get" className="range-form">
            <label htmlFor="range-select">Periodo</label>
            <select id="range-select" name="range" defaultValue={range}>
              <option value="24h">Últimas 24 horas</option><option value="7d">Últimos 7 días</option><option value="30d">Últimos 30 días</option>
            </select>
            <button className="button button-secondary" type="submit">Actualizar</button>
          </form>
        </div>
      </section>

      <section className="interval-note"><span className="calendar-icon">▦</span>
        <span>Eventos entre <strong>{dateTime(from.toISOString())}</strong> y <strong>{dateTime(to.toISOString())}</strong></span>
        <span className="interval-divider" /><span>Los datos se consultan al cargar la vista.</span>
      </section>

      <section className="kpi-grid" aria-label="Indicadores principales">
        {kpis.map((item) => <article className={`kpi-card ${item.style}`} key={item.label}>
          <div className="kpi-top"><span>{item.label}</span><span className="kpi-icon" aria-hidden="true">{item.icon}</span></div>
          <strong className="kpi-value">{item.value}</strong><div className="kpi-note">{item.note}</div>
        </article>)}
        {!summary && <article className="kpi-card kpi-placeholder"><div className="kpi-top"><span>Total de eventos</span><span>—</span></div><strong className="kpi-value">—</strong><div className="kpi-note"><span className="kpi-subtle">{data.summary.error?.message ?? "Cargando datos"}</span></div></article>}
      </section>

      <section className="primary-grid">
        <article className="panel timeline-panel">
          <SectionHeader eyebrow="EVENT ACTIVITY" title="Evolución de eventos" detail={data.timeline.data ? `Agrupación ${data.timeline.data.bucket === "hour" ? "por hora" : "por día"}` : undefined} />
          <p className="panel-description">Volumen por intervalo y severidad reportada. No se muestran intervalos sin eventos.</p>
          {data.timeline.data ? <TimelineChart points={data.timeline.data.points} bucket={data.timeline.data.bucket} /> : <DataError error={data.timeline.error} />}
          <div className="compare-note"><span className="compare-symbol">↔</span> La variación compara intervalos de igual duración; si no hay base anterior, no se calcula porcentaje.</div>
        </article>
        <article className="panel severity-panel">
          <SectionHeader eyebrow="SEVERITY DISTRIBUTION" title="Distribución por severidad" />
          <p className="panel-description">Niveles exactos recibidos de los eventos.</p>
          {summary ? <SeverityDonut items={summary.by_severity} /> : <DataError error={data.summary.error} />}
        </article>
      </section>

      <section className="secondary-grid">
        <article className="panel rules-panel">
          <SectionHeader eyebrow="DETECTION" title="Reglas más frecuentes" detail="Por volumen" />
          <p className="panel-description">Orden proporcionado por Sentinel API.</p>
          {data.rules.data ? data.rules.data.length ? <div className="table-scroll"><table>
            <thead><tr><th>Regla</th><th>Descripción</th><th>Nivel</th><th className="numeric">Eventos</th></tr></thead>
            <tbody>{data.rules.data.map((rule) => <tr key={rule.rule_id}>
              <td><span className="rule-id">{rule.rule_id}</span></td><td className="rule-description">{rule.description ?? "—"}</td>
              <td>{rule.rule_level === null ? <span className="unknown-tag">Sin dato</span> : <span className="level-tag">{rule.rule_level}</span>}</td>
              <td className="numeric count-cell">{number(rule.count)}</td>
            </tr>)}</tbody>
          </table></div> : <div className="empty-inline">No hay reglas en este intervalo.</div> : <DataError error={data.rules.error} />}
        </article>
        <article className="panel categories-panel">
          <SectionHeader eyebrow="EVENT CATEGORIES" title="Categorías" />
          <p className="panel-description">Categorías informadas por los eventos.</p>
          {summary ? <DistributionRows items={categories} label={(value) => value} /> : <DataError error={data.summary.error} />}
          <div className="category-footnote">Un evento puede pertenecer a más de una categoría.</div>
        </article>
      </section>

      <section className="secondary-grid lower-grid">
        <article className="panel network-panel">
          <SectionHeader eyebrow="NETWORK ACTIVITY" title="IPs observadas" detail="Actividad, no reputación" />
          <p className="panel-description">Direcciones más frecuentes en el intervalo consultado.</p>
          {data.network.data ? networkItems.length ? <div className="ip-list">
            {networkItems.map((item, index) => <div className="ip-row" key={`${item.direction}-${item.value}`}>
              <span className="ip-rank">{String(index + 1).padStart(2, "0")}</span>
              <span className="ip-address">{item.value}</span>
              <span className={`direction-tag ${item.direction === "Origen" ? "direction-source" : "direction-destination"}`}>{item.direction}</span>
              <strong>{number(item.count)}</strong>
            </div>)}
          </div> : <div className="empty-inline">No hay IPs disponibles en este intervalo.</div> : <DataError error={data.network.error} />}
          {data.network.data && <div className="network-metadata"><span>Protocolos frecuentes</span><div>{data.network.data.protocols.slice(0, 4).map((item) => <span className="protocol-chip" key={item.value}>{item.value} <b>{number(item.count)}</b></span>)}</div></div>}
        </article>
        <article className="panel servers-panel">
          <SectionHeader eyebrow="INFRASTRUCTURE" title="Actividad por servidor" />
          <p className="panel-description">Distribución asociada al inventario Sentinel.</p>
          {data.servers.data ? data.servers.data.items.length ? <div className="server-list">
            {data.servers.data.items.map((server) => <div className="server-item" key={server.server_id}>
              <div className="server-item-head"><span className={`server-icon${server.server_id === 0 ? " server-unmapped" : ""}`}>{server.server_id === 0 ? "?" : "⌂"}</span>
                <span className="server-name-block"><strong>{server.server_id === 0 ? "Sin asociar a inventario" : server.server_name ?? `Servidor #${server.server_id}`}</strong><small>{server.server_id === 0 ? "server_id 0 · asociación pendiente" : `ID ${server.server_id}`}</small></span>
                <strong className="server-total">{number(server.total)}</strong>
              </div>
              <div className="server-severity-strip" aria-label="Distribución por severidad">{server.by_severity.map((level) => <span key={level.severity} title={`${severityLabel(level.severity)}: ${number(level.count)}`} style={{ width: `${server.total ? Math.max(2, (level.count / server.total) * 100) : 0}%`, backgroundColor: severityColor(level.severity) }} />)}</div>
              <div className="server-levels">{server.by_severity.slice(0, 4).map((level) => <span key={level.severity}><i style={{ backgroundColor: severityColor(level.severity) }} />{severityLabel(level.severity)} <b>{number(level.count)}</b></span>)}</div>
            </div>)}
          </div> : <div className="empty-inline">No hay actividad por servidor en este intervalo.</div> : <DataError error={data.servers.error} />}
        </article>
      </section>

      <footer className="page-footer"><span>Sentinel Security <i>·</i> Consola de monitoreo</span><span>La ausencia de severidad se presenta como “Sin severidad”; no equivale a nivel bajo.</span></footer>
    </main>
  </div>;
}
