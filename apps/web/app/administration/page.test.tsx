import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen } from "@testing-library/react";
import AdministrationPage from "./page";
import type { User } from "../lib/api";

const api = vi.hoisted(() => ({ currentUser: vi.fn(), sessionToken: vi.fn(), administrationUsers: vi.fn(),
  administrationRoles: vi.fn(), administrationSessions: vi.fn(), administrationAudit: vi.fn() }));
vi.mock("../lib/api", () => api);

const admin: User = { id: 1, username: "admin", role: "admin", is_active: true,
  created_at: "2026-12-01T00:00:00Z", last_login_at: null };
const user = { id: 2, username: "viewer", role: "viewer", is_active: true,
  created_at: "2026-12-01T00:00:00Z", last_login_at: null } as User;
const emptyPage = { data: { items: [], offset: 0, limit: 50, total: 0 }, error: null };

describe("administration page access", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.sessionToken.mockResolvedValue("server-side-session");
    api.administrationUsers.mockResolvedValue(emptyPage);
    api.administrationRoles.mockResolvedValue({ data: { items: [] }, error: null });
    api.administrationSessions.mockResolvedValue(emptyPage);
    api.administrationAudit.mockResolvedValue(emptyPage);
  });

  it("shows the login when there is no human session", async () => {
    api.currentUser.mockResolvedValue({ data: null, error: null });
    const page = await AdministrationPage({ searchParams: Promise.resolve({}) });
    render(page);
    expect(screen.getByRole("heading", { name: "Iniciar sesión" })).toBeInTheDocument();
    expect(api.administrationUsers).not.toHaveBeenCalled();
  });

  it("denies viewer without requesting administrative data", async () => {
    api.currentUser.mockResolvedValue({ data: user, error: null });
    const page = await AdministrationPage({ searchParams: Promise.resolve({}) });
    render(page);
    expect(screen.getByText("Esta sección está disponible exclusivamente para administradores.")).toBeInTheDocument();
    expect(api.administrationAudit).not.toHaveBeenCalled();
  });

  it("loads admin data with bounded filters and keeps session server-side", async () => {
    api.currentUser.mockResolvedValue({ data: admin, error: null });
    const page = await AdministrationPage({ searchParams: Promise.resolve({ tab: "audit", action: "login", offset: "50" }) });
    render(page);
    expect(await screen.findByRole("heading", { name: "Auditoría" })).toBeInTheDocument();
    expect(api.administrationUsers).not.toHaveBeenCalled();
    expect(api.administrationAudit).toHaveBeenCalledWith("server-side-session", expect.objectContaining({ action: "login", offset: 50 }));
    expect(api.administrationRoles).not.toHaveBeenCalled();
    expect(api.administrationSessions).not.toHaveBeenCalled();
    expect(document.body.textContent).not.toContain("server-side-session");
  });
});
