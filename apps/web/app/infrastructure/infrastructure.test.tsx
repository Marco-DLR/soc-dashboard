import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { InfrastructureExplorer } from "./view";
import { buildInfrastructureHref, parseInfrastructureQuery } from "./query";
import { admin, infrastructureAgentFixture, infrastructureServerFixture, infrastructureSummaryFixture,
  integrationsFixture, viewer, wazuhAgentsFixture } from "../../tests/fixtures";
import type { InfrastructureQuery } from "./query";
import type { InfrastructurePage, IntegrationStatus, Result } from "../lib/api";

vi.mock("../actions", () => ({ logoutAction: vi.fn() }));
vi.mock("next/navigation", () => ({ usePathname: () => "/infrastructure" }));
vi.mock("next/link", () => ({ default: (props: React.ComponentProps<"a">) => <a {...props} /> }));

const queryFrom = (value = "") => parseInfrastructureQuery(new URLSearchParams(value));
const summaryResult: Result<typeof infrastructureSummaryFixture> = { data: infrastructureSummaryFixture, error: null };
const serverResult: Result<InfrastructurePage<typeof infrastructureServerFixture>> = {
  data: { items: [infrastructureServerFixture], total: 1, offset: 0, limit: 50 }, error: null,
};
const agentResult: Result<InfrastructurePage<typeof infrastructureAgentFixture>> = {
  data: { items: [infrastructureAgentFixture], total: 1, offset: 0, limit: 50 }, error: null,
};
const integrationResult: Result<{ items: IntegrationStatus[] }> = { data: { items: integrationsFixture }, error: null };
const renderInfrastructure = (options: {
  query?: InfrastructureQuery;
  summary?: typeof summaryResult;
  servers?: typeof serverResult;
  agents?: typeof agentResult;
  integrations?: typeof integrationResult;
  detail?: Result<typeof infrastructureServerFixture> | null;
  wazuh?: Result<typeof wazuhAgentsFixture> | null;
  user?: typeof viewer;
} = {}) => render(<InfrastructureExplorer user={options.user ?? viewer} query={options.query ?? queryFrom()}
  summary={options.summary ?? summaryResult} servers={options.servers ?? serverResult}
  agents={options.agents ?? agentResult} integrations={options.integrations ?? integrationResult}
  detail={options.detail ?? null} wazuh={options.wazuh ?? null} />);

describe("D6.3 Infrastructure & Servers", () => {
  it("renders real-schema inventory, Sentinel agent, and integrations for viewer", () => {
    renderInfrastructure();
    expect(screen.getByRole("heading", { name: "Infrastructure & Servers" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Servidores" })).toBeInTheDocument();
    expect(screen.getAllByText("edge-07").length).toBeGreaterThan(0);
    expect(screen.getByText("sentinel-agent-008")).toBeInTheDocument();
    expect(screen.getByText("Prometheus")).toBeInTheDocument();
    expect(screen.getAllByText("No configurado").length).toBeGreaterThan(0);
  });

  it("preserves unknown liveness instead of labeling a server online or offline", () => {
    renderInfrastructure();
    expect(screen.getAllByText("Desconocido").length).toBeGreaterThan(0);
    expect(screen.getAllByText(/No existe un umbral de heartbeat configurado/).length).toBeGreaterThan(0);
    expect(screen.queryByText("Online")).not.toBeInTheDocument();
    expect(screen.queryByText("Offline")).not.toBeInTheDocument();
    expect(screen.getAllByText("No disponible").length).toBeGreaterThan(0);
  });

  it("lets viewer, responder, and admin access read-only infrastructure views", () => {
    for (const user of [viewer, { ...viewer, role: "responder" as const }, admin]) {
      const { unmount } = renderInfrastructure({ user });
      expect(screen.getByRole("heading", { name: "Infrastructure & Servers" })).toBeInTheDocument();
      unmount();
    }
  });

  it("shows details without inventing IP, OS version, resources, queue, or last-send fields", () => {
    renderInfrastructure({ query: queryFrom("server_id=7"), detail: { data: infrastructureServerFixture, error: null } });
    expect(screen.getByRole("dialog", { name: "Detalle del servidor" })).toBeInTheDocument();
    expect(screen.getByText("CPU")).toBeInTheDocument();
    expect(screen.getAllByText("No disponible").length).toBeGreaterThan(2);
    expect(screen.getByText("Estas métricas no se recopilan en el modelo actual.")).toBeInTheDocument();
    expect(screen.getByText("Último envío exitoso")).toBeInTheDocument();
  });

  it("renders Wazuh API, Manager daemon, counts, and unassociated agents only after data is available", () => {
    renderInfrastructure({ query: queryFrom("wazuh=1"), wazuh: { data: wazuhAgentsFixture, error: null } });
    expect(screen.getByText("Conexión API")).toBeInTheDocument();
    expect(screen.getByText("wazuh-apid: running")).toBeInTheDocument();
    expect(screen.getAllByText("1").length).toBeGreaterThan(0);
    expect(screen.getByText("Sin asociar")).toBeInTheDocument();
    expect(screen.getByText("Estado del Manager")).toBeInTheDocument();
  });

  it("does not claim external integrations are connected without configuration", () => {
    renderInfrastructure();
    for (const name of ["Prometheus", "Suricata", "CrowdSec"]) {
      expect(screen.getByText(name)).toBeInTheDocument();
      expect(screen.getByText(`No existe configuración verificable de ${name}.`)).toBeInTheDocument();
    }
  });

  it("shows partial errors while retaining successful inventory and counts", () => {
    renderInfrastructure({ servers: { data: null, error: { kind: "dependency_unavailable", message: "Database unavailable." } } });
    expect(screen.getByText("sentinel-agent-008")).toBeInTheDocument();
    expect(screen.getByText("Servidores registrados")).toBeInTheDocument();
    expect(screen.getByText("Dependencia no disponible")).toBeInTheDocument();
    expect(screen.getByText(/Consultas parciales/)).toBeInTheDocument();
  });

  it("labels session and permission errors clearly", () => {
    renderInfrastructure({ integrations: { data: null, error: { kind: "forbidden", message: "No autorizado." } } });
    expect(screen.getByText("Acceso denegado")).toBeInTheDocument();
  });

  it("keeps empty inventory as a valid empty state", () => {
    renderInfrastructure({ servers: { data: { items: [], total: 0, offset: 0, limit: 50 }, error: null } });
    expect(screen.getByText("No hay servidores que coincidan con estos filtros.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("supports validated filters, sorting, and bounded offset links without losing criteria", () => {
    const query = queryFrom("search=edge&environment=staging&state=pending&sort_by=hostname&sort_order=desc&offset=50");
    renderInfrastructure({ query, servers: { data: { items: [infrastructureServerFixture], total: 110, offset: 50, limit: 50 }, error: null } });
    expect(screen.getByLabelText("Buscar servidor")).toHaveValue("edge");
    const next = new URL(screen.getByRole("link", { name: "Siguiente" }).getAttribute("href")!, "http://localhost");
    expect(next.searchParams.get("search")).toBe("edge");
    expect(next.searchParams.get("environment")).toBe("staging");
    expect(next.searchParams.get("offset")).toBe("100");
    expect(buildInfrastructureHref(query, { server_id: undefined })).not.toContain("server_id");
  });

  it("rejects invalid pagination and filter values before querying", () => {
    expect(queryFrom("limit=500").error).toMatch(/tamaño de página/);
    expect(queryFrom("server_id=0").error).toMatch(/ID de servidor/);
    expect(queryFrom("sort_order=random").error).toMatch(/dirección de orden/);
  });

  it("marks Wazuh and Sentinel associations explicitly as unassociated", () => {
    renderInfrastructure({ query: queryFrom("wazuh=1"), wazuh: { data: wazuhAgentsFixture, error: null } });
    expect(screen.getByText("Sin asociar")).toBeInTheDocument();
    expect(screen.getByText(/Las relaciones Wazuh↔Sentinel solo se mostrarían/)).toBeInTheDocument();
  });
});
