import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import InfrastructurePage from "./page";
import { currentUser, infrastructureIntegrations, infrastructureSentinelAgents, infrastructureServerDetail,
  infrastructureServers, infrastructureSummary, infrastructureWazuhAgents, sessionToken } from "../lib/api";
import { infrastructureAgentFixture, infrastructureServerFixture, infrastructureSummaryFixture,
  integrationsFixture, viewer, wazuhAgentsFixture } from "../../tests/fixtures";

vi.mock("../lib/api", () => ({
  currentUser: vi.fn(), sessionToken: vi.fn(), infrastructureSummary: vi.fn(), infrastructureServers: vi.fn(),
  infrastructureSentinelAgents: vi.fn(), infrastructureIntegrations: vi.fn(), infrastructureServerDetail: vi.fn(),
  infrastructureWazuhAgents: vi.fn(),
}));
vi.mock("../components/login-form", () => ({ LoginForm: () => <main>Login form</main> }));
vi.mock("next/navigation", () => ({ usePathname: () => "/infrastructure" }));
vi.mock("next/link", () => ({ default: (props: React.ComponentProps<"a">) => <a {...props} /> }));

const setupDataMocks = () => {
  vi.mocked(infrastructureSummary).mockResolvedValue({ data: infrastructureSummaryFixture, error: null });
  vi.mocked(infrastructureServers).mockResolvedValue({ data: { items: [infrastructureServerFixture], total: 1, offset: 0, limit: 50 }, error: null });
  vi.mocked(infrastructureSentinelAgents).mockResolvedValue({ data: { items: [infrastructureAgentFixture], total: 1, offset: 0, limit: 50 }, error: null });
  vi.mocked(infrastructureIntegrations).mockResolvedValue({ data: { items: integrationsFixture }, error: null });
  vi.mocked(infrastructureServerDetail).mockResolvedValue({ data: infrastructureServerFixture, error: null });
  vi.mocked(infrastructureWazuhAgents).mockResolvedValue({ data: wazuhAgentsFixture, error: null });
};

describe("Infrastructure route authentication and server data flow", () => {
  it("requires a human session before fetching inventory or integration data", async () => {
    vi.mocked(currentUser).mockResolvedValue({ data: null, error: null });
    const element = await InfrastructurePage({ searchParams: Promise.resolve({}) });
    render(element);
    expect(screen.getByText("Login form")).toBeInTheDocument();
    expect(infrastructureServers).not.toHaveBeenCalled();
    expect(infrastructureWazuhAgents).not.toHaveBeenCalled();
  });

  it("loads the authorized server-side inventory after session validation and keeps Wazuh lazy", async () => {
    vi.mocked(currentUser).mockResolvedValue({ data: viewer, error: null });
    vi.mocked(sessionToken).mockResolvedValue("server-only-human-session");
    setupDataMocks();
    const element = await InfrastructurePage({ searchParams: Promise.resolve({ search: "edge" }) });
    render(element);
    expect(screen.getAllByText("edge-07").length).toBeGreaterThan(0);
    expect(infrastructureServers).toHaveBeenCalledWith("server-only-human-session", expect.objectContaining({ search: "edge", sort_by: "name" }));
    expect(infrastructureWazuhAgents).not.toHaveBeenCalled();
    expect(infrastructureIntegrations).toHaveBeenCalledWith("server-only-human-session");
  });

  it("queries Wazuh D1 only when the Wazuh section is explicitly requested", async () => {
    vi.mocked(currentUser).mockResolvedValue({ data: viewer, error: null });
    vi.mocked(sessionToken).mockResolvedValue("server-only-human-session");
    setupDataMocks();
    const element = await InfrastructurePage({ searchParams: Promise.resolve({ wazuh: "1", server_id: "7" }) });
    render(element);
    expect(infrastructureWazuhAgents).toHaveBeenCalledWith("server-only-human-session", expect.objectContaining({ offset: 0, limit: 50 }));
    expect(infrastructureServerDetail).toHaveBeenCalledWith("server-only-human-session", 7);
    expect(screen.getByText("wazuh-apid: running")).toBeInTheDocument();
  });
});
