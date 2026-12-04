import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { Dashboard } from "./dashboard";
import { admin, dashboardFixture, emptyDashboard, viewer } from "../../tests/fixtures";
import type { DashboardData } from "../lib/api";

vi.mock("../actions", () => ({ logoutAction: vi.fn() }));
vi.mock("next/navigation", () => ({ usePathname: () => "/" }));
vi.mock("next/link", () => ({ default: (props: React.ComponentProps<"a">) => <a {...props} /> }));

const date = new Date("2026-12-03T18:00:00Z");
const view = (data: DashboardData = dashboardFixture, user = viewer, range: "24h" | "7d" | "30d" = "24h") =>
  render(<Dashboard user={user} data={data} from={new Date("2026-12-02T18:00:00Z")} to={date} range={range} />);

describe("D5 dashboard rendering", () => {
  it("renders a valid viewer session without administration controls", () => {
    view();
    expect(screen.getAllByText(viewer.username).length).toBeGreaterThan(0);
    expect(screen.getByText("FastAPI disponible")).toBeInTheDocument();
    expect(screen.queryByText("Administration")).not.toBeInTheDocument();
  });

  it("shows administration only for an admin user", () => {
    view(dashboardFixture, admin);
    expect(screen.getByText("Administration")).toBeInTheDocument();
  });

  it("renders real-schema fixture data and accessible chart tooltips", () => {
    const { container } = view();
    expect(screen.getByText("Multiple authentication failures")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.4")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Eventos por intervalo y severidad" })).toBeInTheDocument();
    expect(container.querySelector("svg title")?.textContent).toMatch(/eventos/);
  });

  it("displays unknown severity without treating it as a numeric level", () => {
    view();
    expect(screen.getAllByText("Sin severidad").length).toBeGreaterThan(0);
    expect(screen.queryByText("Nivel unknown")).not.toBeInTheDocument();
  });

  it("marks server_id zero as unassociated", () => {
    view();
    expect(screen.getByText("Sin asociar a inventario")).toBeInTheDocument();
    expect(screen.getByText("server_id 0 · asociación pendiente")).toBeInTheDocument();
  });

  it("renders valid empty event results as empty states, not errors", () => {
    view(emptyDashboard);
    expect(screen.getByText("Sin eventos en este intervalo")).toBeInTheDocument();
    expect(screen.getByText("No hay reglas en este intervalo.")).toBeInTheDocument();
    expect(screen.getByText("Consultas disponibles")).toBeInTheDocument();
  });

  it("shows degraded service and identifies ClickHouse errors while retaining successful panels", () => {
    const degraded: DashboardData = {
      ...dashboardFixture,
      timeline: { data: null, error: { kind: "clickhouse_unavailable", message: "ClickHouse no está disponible para esta consulta." } },
    };
    view(degraded);
    expect(screen.getByText("Consultas degradadas · 4/5 correctas")).toBeInTheDocument();
    expect(screen.getByText("ClickHouse no disponible")).toBeInTheDocument();
    expect(screen.getByText("ClickHouse no está disponible para esta consulta.")).toBeInTheDocument();
    expect(screen.getByText("Multiple authentication failures")).toBeInTheDocument();
  });

  it("shows endpoint errors from FastAPI", () => {
    const failed: DashboardData = {
      ...dashboardFixture,
      rules: { data: null, error: { kind: "http_error", message: "La consulta respondió con HTTP 500." } },
    };
    view(failed);
    expect(screen.getByText("La consulta respondió con HTTP 500.")).toBeInTheDocument();
    expect(screen.getByText("Consultas degradadas · 4/5 correctas")).toBeInTheDocument();
  });

  it("exposes temporal range options and selects the current range", () => {
    view(dashboardFixture, viewer, "7d");
    const select = screen.getByLabelText("Periodo");
    expect(select).toHaveValue("7d");
    expect(select.querySelectorAll("option")).toHaveLength(3);
    fireEvent.change(select, { target: { value: "30d" } });
    expect(select).toHaveValue("30d");
  });
});
