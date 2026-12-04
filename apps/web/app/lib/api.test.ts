import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cookies } from "next/headers";
import { apiBase, currentUser, dashboardData, eventDetailForFilters, infrastructureIntegrations,
  infrastructureServerDetail, infrastructureServers, infrastructureWazuhAgents, searchEventPage,
  type EventFilters, type User } from "./api";

vi.mock("next/headers", () => ({ cookies: vi.fn() }));

const validUser: User = {
  id: 4, username: "viewer@example.test", role: "viewer", is_active: true,
  created_at: "2026-12-01T00:00:00Z", last_login_at: null,
};
const response = (status: number, body: unknown = {}) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

describe("API origin policy", () => {
  const previousUrl = process.env.SENTINEL_API_INTERNAL_URL;
  beforeEach(() => { vi.stubEnv("NODE_ENV", "development"); });
  afterEach(() => {
    process.env.SENTINEL_API_INTERNAL_URL = previousUrl;
    vi.unstubAllEnvs();
  });

  it.each(["http://localhost:8000", "http://127.0.0.1:8000", "http://[::1]:8000", "https://api.example.test"])("accepts safe origin %s", (value) => {
    process.env.SENTINEL_API_INTERNAL_URL = value;
    expect(apiBase().origin).toBe(value);
  });

  it("rejects remote HTTP without echoing URL secrets", () => {
    process.env.SENTINEL_API_INTERNAL_URL = "http://user:secret@remote.example.test/path";
    expect(() => apiBase()).toThrow();
    try { apiBase(); } catch (error) { expect(String(error)).not.toContain("secret"); }
  });

  it.each([
    "http://user:secret@localhost:8000",
    "https://localhost:8000/path",
    "https://localhost:8000/?key=secret",
    "https://localhost:8000/?",
    "https://localhost:8000/#fragment",
    "https://localhost:8000/#",
    "https://@localhost:8000",
    "not a url",
  ])("rejects malformed origin %s", (value) => {
    process.env.SENTINEL_API_INTERNAL_URL = value;
    expect(() => apiBase()).toThrow();
  });

  it("requires HTTPS in production, including loopback", () => {
    vi.stubEnv("NODE_ENV", "production");
    process.env.SENTINEL_API_INTERNAL_URL = "http://localhost:8000";
    expect(() => apiBase()).toThrow(/HTTPS/);
  });

  it("accepts HTTPS in production", () => {
    vi.stubEnv("NODE_ENV", "production");
    process.env.SENTINEL_API_INTERNAL_URL = "https://api.example.test";
    expect(apiBase().protocol).toBe("https:");
  });
});

describe("session and event API responses", () => {
  beforeEach(() => {
    vi.stubEnv("NODE_ENV", "development");
    process.env.SENTINEL_API_INTERNAL_URL = "http://127.0.0.1:8000";
    vi.mocked(cookies).mockResolvedValue({ get: () => ({ value: "session-test-token" }) } as never);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("accepts a valid session", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response(200, validUser)));
    await expect(currentUser()).resolves.toEqual({ data: validUser, error: null });
  });

  it("treats an expired session as unauthenticated", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response(401)));
    await expect(currentUser()).resolves.toEqual({ data: null, error: null });
  });

  it("maps 401 and 403 from event queries safely", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response(401)));
    const expired = await dashboardData("token", new Date("2026-12-03T00:00:00Z"), new Date("2026-12-04T00:00:00Z"));
    expect(expired.summary.error?.kind).toBe("session_expired");
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response(403)));
    const denied = await dashboardData("token", new Date("2026-12-03T00:00:00Z"), new Date("2026-12-04T00:00:00Z"));
    expect(denied.summary.error?.kind).toBe("forbidden");
  });

  it("identifies ClickHouse 503 and preserves valid empty responses", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation((input: URL | RequestInfo) =>
      String(input).endsWith("/summary?") || String(input).includes("/summary?") ? response(503) : response(200, [])));
    const data = await dashboardData("token", new Date("2026-12-03T00:00:00Z"), new Date("2026-12-04T00:00:00Z"));
    expect(data.summary.error?.kind).toBe("clickhouse_unavailable");
    expect(data.rules.data).toEqual([]);
    expect(data.rules.error).toBeNull();
  });

  it("serializes requested query bounds as UTC ISO timestamps", async () => {
    const fetchMock = vi.fn().mockResolvedValue(response(200, {}));
    vi.stubGlobal("fetch", fetchMock);
    await dashboardData("token", new Date("2026-12-03T05:00:00-06:00"), new Date("2026-12-04T05:00:00-06:00"));
    const requested = new URL(String(fetchMock.mock.calls[0][0]));
    expect(requested.searchParams.get("date_from")).toBe("2026-12-03T11:00:00.000Z");
    expect(requested.searchParams.get("date_to")).toBe("2026-12-04T11:00:00.000Z");
  });

  it("uses the real keyset endpoint with combined filters and forwards session only server-side", async () => {
    const fetchMock = vi.fn().mockResolvedValue(response(200, { items: [], next_cursor: "next-page-cursor", page_size: 50 }));
    vi.stubGlobal("fetch", fetchMock);
    const filters: EventFilters = {
      date_from: "2026-12-03T00:00:00.000Z", date_to: "2026-12-04T00:00:00.000Z",
      server_id: "0", agent_id: "004", severity: "10", rule_id: "5710", category: "authentication",
      source_ip: "192.0.2.4", destination_ip: "198.51.100.8", protocol: "tcp", search: "failure",
    };
    const result = await searchEventPage("opaque-session", filters, { cursor: "real-cursor", sort_order: "asc" });
    expect(result.data?.next_cursor).toBe("next-page-cursor");
    const url = new URL(String(fetchMock.mock.calls[0][0]));
    expect(url.pathname).toBe("/api/v1/events");
    expect(url.searchParams.get("cursor")).toBe("real-cursor");
    expect(url.searchParams.get("sort_order")).toBe("asc");
    expect(url.searchParams.get("server_id")).toBe("0");
    expect(url.searchParams.get("destination_ip")).toBe("198.51.100.8");
    expect(fetchMock.mock.calls[0][1].headers.Cookie).toBe("sentinel_session=opaque-session");
  });

  it("maps invalid cursors and correctly encodes detail IDs with filters", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response(422)));
    const filters: EventFilters = { date_from: "2026-12-03T00:00:00.000Z", date_to: "2026-12-04T00:00:00.000Z" };
    const badCursor = await searchEventPage("token", filters, { cursor: "bad" });
    expect(badCursor.error?.kind).toBe("cursor_invalid");

    const fetchMock = vi.fn().mockResolvedValue(response(200, { event_id: "evt/a" }));
    vi.stubGlobal("fetch", fetchMock);
    await eventDetailForFilters("token", "evt/a", filters);
    const url = new URL(String(fetchMock.mock.calls[0][0]));
    expect(url.pathname).toBe("/api/v1/events/evt%2Fa");
    expect(url.searchParams.get("date_from")).toBe(filters.date_from);
  });
});

describe("infrastructure API requests", () => {
  beforeEach(() => {
    vi.stubEnv("NODE_ENV", "development");
    process.env.SENTINEL_API_INTERNAL_URL = "http://127.0.0.1:8000";
  });
  afterEach(() => vi.unstubAllGlobals());

  it("queries server filters and sorting through the authenticated server-side client", async () => {
    const fetchMock = vi.fn().mockResolvedValue(response(200, { items: [], total: 0, offset: 0, limit: 25 }));
    vi.stubGlobal("fetch", fetchMock);
    await infrastructureServers("server-session", { limit: 25, search: "edge", environment: "staging",
      state: "unknown", sort_by: "created_at", sort_order: "desc" });
    const url = new URL(String(fetchMock.mock.calls[0][0]));
    expect(url.pathname).toBe("/api/v1/infrastructure/servers");
    expect(url.searchParams.get("search")).toBe("edge");
    expect(url.searchParams.get("state")).toBe("unknown");
    expect(url.searchParams.get("sort_by")).toBe("created_at");
    expect(url.searchParams.get("sort_order")).toBe("desc");
    expect(fetchMock.mock.calls[0][1].headers.Cookie).toBe("sentinel_session=server-session");
  });

  it("maps infrastructure unavailability and server 404 without ClickHouse or event wording", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response(503)));
    const integrations = await infrastructureIntegrations("server-session");
    expect(integrations.error?.kind).toBe("dependency_unavailable");
    expect(integrations.error?.message).not.toMatch(/ClickHouse/);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response(404)));
    const detail = await infrastructureServerDetail("server-session", 7);
    expect(detail.error?.kind).toBe("not_found");
    expect(detail.error?.message).toContain("servidor");
  });

  it("uses the dedicated D1 read-only agent endpoint and preserves unassociated results", async () => {
    const fetchMock = vi.fn().mockResolvedValue(response(200, { items: [], total: 0, offset: 0, limit: 50,
      api_status: "available", manager_state: "unknown", manager_status: {}, manager_version: null, manager_hostname: null,
      active_count: 0, disconnected_count: 0, integration_state: "available", last_sync_at: null }));
    vi.stubGlobal("fetch", fetchMock);
    await infrastructureWazuhAgents("session", { offset: 50, limit: 50, status: "disconnected", search: "node" });
    const url = new URL(String(fetchMock.mock.calls[0][0]));
    expect(url.pathname).toBe("/api/v1/infrastructure/agents/wazuh");
    expect(url.searchParams.get("status")).toBe("disconnected");
    expect(url.searchParams.get("offset")).toBe("50");
    expect(fetchMock.mock.calls[0][1].headers.Cookie).toBe("sentinel_session=session");
  });
});
