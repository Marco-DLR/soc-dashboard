"use client";

import Link from "next/link";
import { useState } from "react";
import type { ApiError, EventRecord } from "../lib/api";
import type { EventFormValues } from "./query";
import { buildEventsHref } from "./query";
import { severityColor } from "../components/charts";

const eventTimeFormat = new Intl.DateTimeFormat("es-MX", {
  year: "numeric", month: "long", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "America/Mexico_City",
});
const show = (value: string | number | null | undefined) => value === null || value === undefined || value === "" ? "No disponible" : String(value);
const prettyJson = (value: unknown) => {
  try { return JSON.stringify(value, null, 2) ?? "No disponible"; } catch { return "No disponible"; }
};
const severityText = (value: string | null) => !value || value === "unknown" ? "Sin severidad" : `Nivel ${value}`;

function Property({ label, value }: { label: string; value: string | number | null | undefined }) {
  return <div className="event-detail-property"><dt>{label}</dt><dd>{show(value)}</dd></div>;
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      setState("failed");
    }
  }
  return <button type="button" className="copy-button" onClick={copy} aria-label={`Copiar ${label}`}>
    {state === "copied" ? "Copiado" : state === "failed" ? "No se pudo copiar" : `Copiar ${label}`}
  </button>;
}

export function EventDetailPanel({ event, error, form, cursor }: {
  event: EventRecord | null;
  error: ApiError | null;
  form: EventFormValues;
  cursor?: string;
}) {
  const closeHref = buildEventsHref(form, { cursor });
  const json = event?.raw_event === null || event?.raw_event === undefined ? null : prettyJson(event.raw_event);
  return <>
    <Link href={closeHref} className="event-detail-backdrop" aria-label="Cerrar detalle del evento" />
    <aside className="event-detail-panel" aria-label="Detalle del evento" aria-modal="true" role="dialog">
      <header className="event-detail-heading"><div><span className="eyebrow">INVESTIGACIÓN</span><h2>Detalle del evento</h2></div>
        <Link href={closeHref} className="event-detail-close" aria-label="Cerrar detalle">×</Link></header>
      {error && <div className="event-detail-error"><strong>{error.kind === "session_expired" ? "Sesión expirada" : error.kind === "forbidden" ? "Acceso denegado" : error.kind === "clickhouse_unavailable" ? "ClickHouse no disponible" : error.kind === "not_found" ? "Evento no encontrado" : error.kind === "cursor_invalid" ? "Cursor inválido" : "No se pudo cargar el detalle"}</strong><p>{error.message}</p></div>}
      {!error && !event && <p className="event-detail-missing">El detalle no está disponible para esta selección.</p>}
      {event && <>
        <section className="event-detail-identity"><div className="event-detail-severity"><i style={{ backgroundColor: severityColor(event.severity || "unknown") }} />{severityText(event.severity)}</div>
          <strong className="event-detail-id">{event.event_id}</strong><CopyButton value={event.event_id} label="ID de evento" />
          {event.wazuh_document_id && <div className="event-doc-id"><span>Documento Wazuh</span><code>{event.wazuh_document_id}</code><CopyButton value={event.wazuh_document_id} label="ID de documento Wazuh" /></div>}
        </section>
        <section className="event-detail-section"><h3>Evento</h3><dl>
          <Property label="Fecha y hora · Ciudad de México" value={eventTimeFormat.format(new Date(event.event_time))} />
          <Property label="Regla" value={event.rule_id} /><Property label="Nivel de regla" value={event.rule_level} />
          <Property label="Descripción" value={event.rule_description} /><Property label="Origen" value={event.source} />
          <Property label="Categoría" value={event.event_category?.map((category) => category === "unknown" ? "Sin categoría" : category).join(", ") ?? null} />
        </dl></section>
        <section className="event-detail-section"><h3>Servidor y agente</h3><dl>
          <Property label="Servidor" value={event.server_id === 0 ? "Sin asociar · server_id 0" : event.server_name ?? `Servidor #${event.server_id}`} />
          <Property label="ID de servidor" value={event.server_id} /><Property label="ID de agente" value={event.agent_id} />
          <Property label="Hostname / agente" value={event.hostname} /><Property label="Usuario" value={event.username} />
        </dl></section>
        <section className="event-detail-section"><h3>Actividad de red</h3><dl>
          <Property label="Protocolo" value={event.protocol} /><Property label="Puerto de origen" value={event.source_port} />
          <Property label="Puerto de destino" value={event.destination_port} /><Property label="Ubicación" value={event.location === null ? null : prettyJson(event.location)} />
        </dl>
          {event.source_ip && <div className="event-copy-value"><span><small>IP de origen</small><code>{event.source_ip}</code></span><CopyButton value={event.source_ip} label="IP de origen" /></div>}
          {event.destination_ip && <div className="event-copy-value"><span><small>IP de destino</small><code>{event.destination_ip}</code></span><CopyButton value={event.destination_ip} label="IP de destino" /></div>}
        </section>
        <section className="event-detail-section"><h3>Fuente</h3><dl>
          <Property label="Decoder" value={event.decoder} /><Property label="Manager" value={event.manager} />
          <Property label="Índice de origen" value={event.index_name} />
        </dl></section>
        <section className="event-detail-section event-raw-section"><div className="event-raw-heading"><h3>Evento original · raw_event</h3>{json !== null && <CopyButton value={json} label="JSON original" />}</div>
          {json === null ? <p className="event-detail-missing">El evento no incluye raw_event.</p> : <pre tabIndex={0} aria-label="JSON original del evento">{json}</pre>}
        </section>
      </>}
    </aside>
  </>;
}
