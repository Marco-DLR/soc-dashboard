import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { AdministrationView } from "./view";
import type { AdminPage, AdminRole, AdminSession, AdminUser, AuditEvent, Result, User } from "../lib/api";
import { revokeSessionAction, updateUserAction } from "./actions";

vi.mock("./actions", () => ({
  createUserAction: vi.fn(), updateUserAction: vi.fn(),
  revokeSessionAction: vi.fn(), revokeUserSessionsAction: vi.fn(),
}));

const user: User = { id: 1, username: "root@example.test", role: "admin", is_active: true,
  created_at: "2026-12-01T12:00:00Z", last_login_at: "2026-12-03T12:00:00Z" };
const adminUsers: AdminPage<AdminUser> = { total: 2, offset: 0, limit: 50, items: [
  { ...user, last_activity_at: "2026-12-03T12:30:00Z" },
  { id: 2, username: "viewer@example.test", role: "viewer", is_active: true,
    created_at: "2026-12-02T12:00:00Z", last_login_at: null, last_activity_at: null },
] };
const roles: { items: AdminRole[] } = { items: [
  { role: "viewer", permissions: ["events:read", "infrastructure:read"], description: "Consulta." },
  { role: "responder", permissions: ["events:read", "infrastructure:read"], description: "Sin acciones de respuesta implementadas." },
  { role: "admin", permissions: ["events:read", "users:manage"], description: "Administración." },
] };
const sessions: AdminPage<AdminSession> = { total: 1, offset: 0, limit: 50, items: [
  { id: "12345678-1234-4234-8234-123456789abc", user_id: 2, username: "viewer@example.test",
    created_at: "2026-12-03T10:00:00Z", expires_at: "2026-12-03T20:00:00Z",
    last_seen_at: "2026-12-03T11:00:00Z", revoked_at: null, state: "active" },
] };
const audit: AdminPage<AuditEvent> = { total: 1, offset: 0, limit: 50, items: [
  { id: 8, occurred_at: "2026-12-03T11:00:00Z", actor_user_id: 1, actor_username: "root@example.test",
    action: "session_revoked", outcome: "success", resource_type: "session", resource_id: "12abcdef-1234-4234-8234-123456789abc" },
] };
const ok = <T,>(data: T): Result<T> => ({ data, error: null });
const props = (overrides: Partial<React.ComponentProps<typeof AdministrationView>> = {}) => ({
  user, tab: "users", notice: "", users: ok(adminUsers), roles: ok(roles),
  sessions: ok(sessions), audit: ok(audit), filters: {}, ...overrides,
});

describe("D6.4 administration interface", () => {
  afterEach(() => { vi.restoreAllMocks(); });

  it("renders searchable, filterable and paginated users without sensitive hashes", () => {
    render(<AdministrationView {...props()} />);
    expect(screen.getByRole("heading", { name: "Administración" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Usuarios" })).toBeInTheDocument();
    expect(screen.getByText("viewer@example.test")).toBeInTheDocument();
    expect(screen.getByLabelText("Buscar usuario")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Aplicar" })).toBeInTheDocument();
    expect(screen.getByText("Última actividad", { selector: "th" })).toBeInTheDocument();
    expect(screen.getByText("1–2 de 2")).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("password_hash");
    expect(document.body.textContent).not.toContain("token_hash");
    vi.spyOn(window, "confirm").mockReturnValue(false);
    const deactivate = screen.getByRole("button", { name: "Desactivar" });
    fireEvent.submit(deactivate.closest("form")!);
    expect(updateUserAction).not.toHaveBeenCalled();
  });

  it("shows the actual roles and explains that responder has no implemented response actions", () => {
    render(<AdministrationView {...props({ tab: "roles" })} />);
    expect(screen.getByRole("heading", { name: "Roles y permisos" })).toBeInTheDocument();
    expect(screen.getAllByText("events:read")).toHaveLength(3);
    expect(screen.getByText(/Sin acciones de respuesta implementadas/)).toBeInTheDocument();
    expect(screen.getAllByText("viewer").length).toBeGreaterThan(0);
    expect(screen.getAllByText("responder").length).toBeGreaterThan(0);
    expect(screen.getAllByText("admin").length).toBeGreaterThan(0);
  });

  it("renders session status, abbreviated identifier and revocation confirmations", () => {
    render(<AdministrationView {...props({ tab: "sessions" })} />);
    expect(screen.getByRole("heading", { name: "Sesiones" })).toBeInTheDocument();
    expect(screen.getByText("12345678…")).toBeInTheDocument();
    expect(screen.getByText("Activa")).toBeInTheDocument();
    const confirms = vi.spyOn(window, "confirm").mockReturnValue(false);
    const revoke = screen.getByRole("button", { name: "Revocar" });
    fireEvent.submit(revoke.closest("form")!);
    expect(confirms).toHaveBeenCalled();
    expect(revokeSessionAction).not.toHaveBeenCalled();
  });

  it("shows read-only audit filters, actor, resource and outcome", () => {
    render(<AdministrationView {...props({ tab: "audit" })} />);
    expect(screen.getByRole("heading", { name: "Auditoría" })).toBeInTheDocument();
    expect(screen.getByLabelText("Desde UTC")).toBeInTheDocument();
    expect(screen.getAllByText("root@example.test")).toHaveLength(3);
    expect(screen.getByText("session_revoked")).toBeInTheDocument();
    expect(screen.getByText("session", { selector: "td" })).toBeInTheDocument();
    expect(screen.getByText("12abcdef…")).toBeInTheDocument();
    expect(screen.getByText(/direcciones de origen sólo se conservan como hashes/)).toBeInTheDocument();
  });

  it("renders empty and API error states", () => {
    const empty = ok({ ...adminUsers, items: [], total: 0 });
    const { rerender } = render(<AdministrationView {...props({ users: empty })} />);
    expect(screen.getByText("No hay usuarios que coincidan con estos filtros.")).toBeInTheDocument();
    rerender(<AdministrationView {...props({ users: { data: null, error: { kind: "dependency_unavailable", message: "Administration data is temporarily unavailable" } } })} />);
    expect(screen.getByRole("alert")).toHaveTextContent("Consulta no disponible");
    expect(screen.getByRole("alert")).toHaveTextContent("Administration data is temporarily unavailable");
  });

  it("shows safe operation messages and requires initial password validation", () => {
    render(<AdministrationView {...props({ notice: "conflict" })} />);
    expect(screen.getByRole("status")).toHaveTextContent("regla de seguridad");
    expect(screen.getByLabelText("Contraseña inicial", { exact: false })).toHaveAttribute("minLength", "12");
    expect(screen.getByRole("button", { name: "Crear usuario" })).toBeEnabled();
  });
});
