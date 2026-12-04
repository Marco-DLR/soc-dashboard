import type { EventFilters } from "../lib/api";

export type EventFormValues = {
  date_from: string;
  date_to: string;
  server_id: string;
  agent_id: string;
  severity: string;
  rule_id: string;
  category: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  search: string;
  sort_order: "asc" | "desc";
};

export type EventExplorerQuery = {
  form: EventFormValues;
  filters: EventFilters;
  cursor: string | undefined;
  eventId: string | undefined;
  error: string | null;
};

const timeZone = "America/Mexico_City";
const formatter = new Intl.DateTimeFormat("en-CA", {
  timeZone, year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});

function localParts(date: Date): number[] {
  const values = Object.fromEntries(formatter.formatToParts(date).map((part) => [part.type, part.value]));
  return ["year", "month", "day", "hour", "minute", "second"].map((key) => Number(values[key]));
}

export function formatMexicoDateTimeInput(date: Date): string {
  const [year, month, day, hour, minute] = localParts(date);
  return `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}T${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`;
}

export function parseMexicoDateTimeInput(value: string): Date | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(value);
  if (!match) {
    const zoned = Date.parse(value);
    return /(?:Z|[+-]\d{2}:?\d{2})$/i.test(value) && Number.isFinite(zoned) ? new Date(zoned) : null;
  }
  const [year, month, day, hour, minute] = match.slice(1).map(Number);
  const desiredUtc = Date.UTC(year, month - 1, day, hour, minute);
  let candidate = desiredUtc;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const [localYear, localMonth, localDay, localHour, localMinute, localSecond] = localParts(new Date(candidate));
    const representedUtc = Date.UTC(localYear, localMonth - 1, localDay, localHour, localMinute, localSecond);
    const correction = desiredUtc - representedUtc;
    candidate += correction;
    if (correction === 0) break;
  }
  const result = new Date(candidate);
  const [actualYear, actualMonth, actualDay, actualHour, actualMinute] = localParts(result);
  if (actualYear !== year || actualMonth !== month || actualDay !== day || actualHour !== hour || actualMinute !== minute) return null;
  return result;
}

function emptyForm(from: Date, to: Date): EventFormValues {
  return {
    date_from: formatMexicoDateTimeInput(from), date_to: formatMexicoDateTimeInput(to),
    server_id: "", agent_id: "", severity: "", rule_id: "", category: "",
    source_ip: "", destination_ip: "", protocol: "", search: "", sort_order: "desc",
  };
}

function value(params: URLSearchParams, key: string): string {
  return (params.get(key) ?? "").trim();
}

function validIPv4(value: string): boolean {
  const parts = value.split(".");
  return parts.length === 4 && parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function validIp(value: string): boolean {
  if (!value.includes(":")) return validIPv4(value);
  if (!/^[0-9a-f:.]+$/i.test(value) || value.includes(":::")) return false;
  let ipv6 = value;
  const lastColon = value.lastIndexOf(":");
  const ipv4Tail = value.slice(lastColon + 1);
  if (ipv4Tail.includes(".")) {
    if (!validIPv4(ipv4Tail)) return false;
    const [a, b, c, d] = ipv4Tail.split(".").map(Number);
    ipv6 = `${value.slice(0, lastColon + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const compressed = ipv6.includes("::");
  if (compressed && ipv6.indexOf("::") !== ipv6.lastIndexOf("::")) return false;
  const [left, right = ""] = compressed ? ipv6.split("::") : [ipv6, ""];
  const groups = [...(left ? left.split(":") : []), ...(right ? right.split(":") : [])];
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return false;
  return compressed ? groups.length < 8 : groups.length === 8;
}

export function parseEventExplorerQuery(params: URLSearchParams, now = new Date()): EventExplorerQuery {
  const defaults = emptyForm(new Date(now.getTime() - 24 * 60 * 60 * 1000), now);
  const rawFrom = value(params, "date_from");
  const rawTo = value(params, "date_to");
  const fromDate = rawFrom ? parseMexicoDateTimeInput(rawFrom) : new Date(now.getTime() - 24 * 60 * 60 * 1000);
  const toDate = rawTo ? parseMexicoDateTimeInput(rawTo) : now;
  const form: EventFormValues = {
    ...defaults,
    date_from: rawFrom ? (fromDate ? formatMexicoDateTimeInput(fromDate) : rawFrom) : defaults.date_from,
    date_to: rawTo ? (toDate ? formatMexicoDateTimeInput(toDate) : rawTo) : defaults.date_to,
    server_id: value(params, "server_id"), agent_id: value(params, "agent_id"), severity: value(params, "severity"),
    rule_id: value(params, "rule_id"), category: value(params, "category"), source_ip: value(params, "source_ip"),
    destination_ip: value(params, "destination_ip"), protocol: value(params, "protocol"), search: value(params, "search"),
    sort_order: value(params, "sort_order") === "asc" ? "asc" : "desc",
  };

  let error: string | null = null;
  if ((rawFrom && !rawTo) || (!rawFrom && rawTo)) error = "Indica las fechas de inicio y fin del intervalo.";
  else if (!fromDate || !toDate) error = "Una fecha no es válida en la zona horaria de Ciudad de México.";
  else if (fromDate >= toDate) error = "La fecha inicial debe ser anterior a la fecha final.";
  else if (params.has("sort_order") && !["asc", "desc"].includes(value(params, "sort_order"))) error = "El orden debe ser ascendente o descendente.";
  else if (value(params, "server_id") && (!/^\d+$/.test(value(params, "server_id")) || BigInt(value(params, "server_id")) > BigInt("18446744073709551615"))) error = "El ID de servidor debe ser un entero no negativo.";
  else if (form.agent_id && (form.agent_id.length > 64)) error = "El ID de agente excede 64 caracteres.";
  else if (form.severity && (form.severity.length > 20 || !/^[A-Za-z0-9_-]+$/.test(form.severity))) error = "La severidad debe contener letras, números, guion o guion bajo (máximo 20).";
  else if (form.rule_id && form.rule_id.length > 64) error = "El ID de regla excede 64 caracteres.";
  else if (form.category && form.category.length > 120) error = "La categoría excede 120 caracteres.";
  else if (form.source_ip && !validIp(form.source_ip)) error = "La IP de origen no es válida.";
  else if (form.destination_ip && !validIp(form.destination_ip)) error = "La IP de destino no es válida.";
  else if (form.protocol && (form.protocol.length > 24 || !/^[A-Za-z0-9_-]+$/.test(form.protocol))) error = "El protocolo contiene caracteres no válidos o excede 24 caracteres.";
  else if (form.search && (form.search.length < 3 || form.search.length > 100)) error = "La búsqueda debe tener entre 3 y 100 caracteres.";
  else if (params.get("cursor") && params.get("cursor")!.length > 4096) error = "El cursor supera el límite permitido.";
  else if (params.get("event_id") && params.get("event_id")!.length > 128) error = "El identificador del evento supera el límite permitido.";

  const filters: EventFilters = {
    date_from: fromDate?.toISOString() ?? "",
    date_to: toDate?.toISOString() ?? "",
    ...(form.server_id ? { server_id: form.server_id } : {}),
    ...(form.agent_id ? { agent_id: form.agent_id } : {}),
    ...(form.severity ? { severity: form.severity } : {}),
    ...(form.rule_id ? { rule_id: form.rule_id } : {}),
    ...(form.category ? { category: form.category } : {}),
    ...(form.source_ip ? { source_ip: form.source_ip } : {}),
    ...(form.destination_ip ? { destination_ip: form.destination_ip } : {}),
    ...(form.protocol ? { protocol: form.protocol } : {}),
    ...(form.search ? { search: form.search } : {}),
  };
  return {
    form, filters,
    cursor: params.get("cursor") || undefined,
    eventId: params.get("event_id") || undefined,
    error,
  };
}

export function buildEventsHref(form: EventFormValues, options: { cursor?: string; eventId?: string } = {}): string {
  const params = new URLSearchParams();
  for (const [key, val] of Object.entries(form)) if (val) params.set(key, val);
  if (options.cursor) params.set("cursor", options.cursor);
  if (options.eventId) params.set("event_id", options.eventId);
  return `/events?${params.toString()}`;
}
