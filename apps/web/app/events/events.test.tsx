import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { readFileSync } from "node:fs";
import { EventExplorer } from "./view";
import { EventDetailPanel } from "./event-detail";
import { buildEventsHref, parseEventExplorerQuery } from "./query";
import { eventFixture, viewer, admin } from "../../tests/fixtures";
import type { EventPage, EventSummary, Result } from "../lib/api";

vi.mock("../actions", () => ({ logoutAction: vi.fn() }));
vi.mock("next/navigation", () => ({ usePathname: () => "/events" }));
vi.mock("next/link", () => ({ default: (props: React.ComponentProps<"a">) => <a {...props} /> }));

const fixedNow = new Date("2026-12-03T18:00:00Z");
const queryFrom = (query = "") => parseEventExplorerQuery(new URLSearchParams(query), fixedNow);
const pageResult = (items = [eventFixture], next_cursor: string | null = null): Result<EventPage> => ({
  data: { items, next_cursor, page_size: 50 }, error: null,
});
const summaryResult: Result<EventSummary> = { data: {
  total: 1, by_severity: [{ value: "unknown", count: 1 }], by_category: [{ value: "authentication", count: 1 }],
  by_server: [{ server_id: 0, server_name: null, count: 1 }], by_agent: [{ agent_id: "004", count: 1 }],
}, error: null };
const renderExplorer = (options: {
  query?: ReturnType<typeof queryFrom>;
  page?: Result<EventPage>;
  summary?: Result<EventSummary>;
  detail?: Result<typeof eventFixture> | null;
  user?: typeof viewer;
} = {}) => render(<EventExplorer user={options.user ?? viewer} query={options.query ?? queryFrom()}
  page={options.page ?? pageResult()} summary={options.summary ?? summaryResult} detail={options.detail ?? null} />);

describe("D6.2 event explorer", () => {
  it("renders the Events page and D5 event fields for authenticated viewers", () => {
    renderExplorer();
    expect(screen.getByRole("heading", { name: "Explorador de eventos" })).toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Resultados de eventos" })).toBeInTheDocument();
    expect(screen.getByText("5710")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.4")).toBeInTheDocument();
  });

  it("allows responder and admin roles to read the same event data", () => {
    for (const user of [{ ...viewer, role: "responder" as const }, admin]) {
      const { unmount } = renderExplorer({ user });
      expect(screen.getByText("evt-d5-001")).toBeInTheDocument();
      unmount();
    }
  });

  it.each([
    ["server_id", "0"], ["agent_id", "004"], ["severity", "10"], ["rule_id", "5710"],
    ["category", "authentication"], ["source_ip", "192.0.2.4"], ["destination_ip", "198.51.100.9"],
    ["protocol", "tcp"], ["search", "failure"],
  ])("retains the supported %s filter in the form", (name, value) => {
    const query = queryFrom(`${name}=${encodeURIComponent(value)}`);
    renderExplorer({ query });
    expect(screen.getByLabelText(new RegExp(name === "server_id" ? "ID de servidor" : name === "agent_id" ? "ID de agente" : name === "rule_id" ? "ID de regla" : name === "source_ip" ? "IP de origen" : name === "destination_ip" ? "IP de destino" : name === "search" ? "Búsqueda por texto" : name === "severity" ? "Severidad exacta" : name === "category" ? "Categoría" : "Protocolo", "i"))).toHaveValue(name === "server_id" ? Number(value) : value);
  });

  it("combines filters and resets keyset cursor when filters are submitted", () => {
    const query = queryFrom("date_from=2026-12-03T10%3A00&date_to=2026-12-03T12%3A00&server_id=0&agent_id=004&severity=10&cursor=current-token");
    const { container } = renderExplorer({ query, page: pageResult([eventFixture], "next-token") });
    const form = container.querySelector("form.event-filter-panel")!;
    expect(form.querySelector("input[name=cursor]")).toBeNull();
    const next = new URL(screen.getByRole("link", { name: /Siguiente página/ }).getAttribute("href")!, "http://localhost");
    expect(next.searchParams.get("server_id")).toBe("0");
    expect(next.searchParams.get("agent_id")).toBe("004");
    expect(next.searchParams.get("severity")).toBe("10");
    expect(next.searchParams.get("cursor")).toBe("next-token");
  });

  it("clears filters through a clean route", () => {
    const query = queryFrom("server_id=0&category=authentication");
    renderExplorer({ query });
    expect(screen.getByRole("link", { name: "Limpiar filtros" })).toHaveAttribute("href", "/events");
  });

  it("uses the backend cursor and preserves a first-page navigation link", () => {
    renderExplorer({ query: queryFrom("server_id=0&cursor=previous-page"), page: pageResult([eventFixture], "backend-next") });
    const next = new URL(screen.getByRole("link", { name: /Siguiente página/ }).getAttribute("href")!, "http://localhost");
    expect(next.searchParams.get("cursor")).toBe("backend-next");
    expect(screen.getByRole("link", { name: "Primera página" })).toHaveAttribute("href", expect.stringContaining("server_id=0"));
  });

  it("opens the selected event detail and shows the raw JSON as text", () => {
    const query = queryFrom("event_id=evt-d5-001");
    renderExplorer({ query, detail: { data: eventFixture, error: null } });
    expect(screen.getByRole("dialog", { name: "Detalle del evento" })).toBeInTheDocument();
    expect(screen.getByLabelText("JSON original del evento")).toHaveTextContent('"timestamp"');
    expect(screen.getByText("manager-a")).toBeInTheDocument();
    expect(screen.getByText("wazuh-alerts-4.x-2026.12.03")).toBeInTheDocument();
  });

  it("labels unknown severity and server_id zero without inventing an association", () => {
    renderExplorer();
    expect(screen.getAllByText("Sin severidad").length).toBeGreaterThan(0);
    expect(screen.getByText("Sin asociar · 0")).toBeInTheDocument();
    expect(screen.getByText("Sin categoría")).toBeInTheDocument();
  });

  it("distinguishes a valid empty search from an error", () => {
    renderExplorer({ page: pageResult([], null), summary: { data: { ...summaryResult.data!, total: 0 }, error: null } });
    expect(screen.getByText("Sin resultados")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it.each([
    [{ kind: "api_unavailable" as const, message: "No se pudo contactar FastAPI." }, "Error de conexión"],
    [{ kind: "session_expired" as const, message: "La sesión expiró." }, "Sesión expirada"],
    [{ kind: "forbidden" as const, message: "El usuario no tiene permiso." }, "Acceso denegado"],
    [{ kind: "clickhouse_unavailable" as const, message: "ClickHouse no está disponible." }, "ClickHouse no disponible"],
    [{ kind: "cursor_invalid" as const, message: "Cursor inválido." }, "Cursor inválido"],
  ])("shows explicit query state for %s", (error, heading) => {
    renderExplorer({ page: { data: null, error } });
    expect(screen.getAllByText(heading).length).toBeGreaterThan(0);
  });

  it("keeps available results and marks summary failures as degraded", () => {
    renderExplorer({ summary: { data: null, error: { kind: "clickhouse_unavailable", message: "ClickHouse no está disponible." } } });
    expect(screen.getByText("evt-d5-001")).toBeInTheDocument();
    expect(screen.getByText("Resultado parcial")).toBeInTheDocument();
    expect(screen.getByText("Consultas degradadas · 1/2")).toBeInTheDocument();
    expect(screen.getByText("ClickHouse no disponible")).toBeInTheDocument();
  });

  it("counts detail failures in the degraded query state", () => {
    renderExplorer({
      query: queryFrom("event_id=evt-d5-001"),
      detail: { data: null, error: { kind: "clickhouse_unavailable", message: "ClickHouse no está disponible." } },
    });
    expect(screen.getByRole("dialog", { name: "Detalle del evento" })).toBeInTheDocument();
    expect(screen.getByText("Consultas degradadas · 2/3")).toBeInTheDocument();
    expect(screen.getAllByText("ClickHouse no disponible").length).toBeGreaterThan(0);
  });

  it("offers cursor recovery and retains the filters", () => {
    const query = queryFrom("server_id=0&cursor=expired-token");
    renderExplorer({ query, page: { data: null, error: { kind: "cursor_invalid", message: "El cursor no coincide." } } });
    const firstPage = new URL(screen.getByRole("link", { name: "Primera página" }).getAttribute("href")!, "http://localhost");
    expect(firstPage.searchParams.get("server_id")).toBe("0");
    expect(firstPage.searchParams.has("cursor")).toBe(false);
  });

  it("copies event IDs, document IDs, IPs, and raw JSON", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
    const { container } = render(<EventDetailPanel event={eventFixture} error={null} form={queryFrom().form} />);
    fireEvent.click(screen.getByRole("button", { name: "Copiar ID de evento" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(eventFixture.event_id));
    fireEvent.click(screen.getByRole("button", { name: "Copiar ID de documento Wazuh" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("wazuh-doc-001"));
    fireEvent.click(screen.getByRole("button", { name: "Copiar IP de origen" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("192.0.2.4"));
    fireEvent.click(screen.getByRole("button", { name: "Copiar JSON original" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(JSON.stringify(eventFixture.raw_event, null, 2)));
    expect(container.querySelector("pre")?.textContent).toContain('"rule"');
  });

  it("validates local dates in Mexico City and converts them to UTC for API filters", () => {
    const query = queryFrom("date_from=2026-12-03T12%3A00&date_to=2026-12-03T13%3A00");
    expect(query.error).toBeNull();
    expect(query.filters.date_from).toBe("2026-12-03T18:00:00.000Z");
    expect(query.filters.date_to).toBe("2026-12-03T19:00:00.000Z");
  });

  it("encodes a reset URL without inventing offsets and responsive CSS scrolls the table", () => {
    const href = buildEventsHref(queryFrom("server_id=0").form, { cursor: "opaque" });
    expect(new URL(href, "http://localhost").searchParams.get("cursor")).toBe("opaque");
    const css = readFileSync("app/globals.css", "utf8");
    expect(css).toMatch(/\.events-table-scroll\{[^}]*overflow-x:\s*auto/);
  });
});
