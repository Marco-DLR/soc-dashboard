import { LoginForm } from "../components/login-form";
import {
  administrationAudit, administrationRoles, administrationSessions,
  administrationUsers, currentUser, sessionToken,
} from "../lib/api";
import { AdministrationView } from "./view";

type Search = Record<string, string | string[] | undefined>;
const one = (value: string | string[] | undefined) => typeof value === "string" ? value : "";
const int = (value: string, fallback: number) => /^\d+$/.test(value) ? Math.min(Number(value), 1_000_000) : fallback;

export default async function AdministrationPage({ searchParams }: { searchParams: Promise<Search> }) {
  const params = await searchParams;
  const session = await currentUser();
  if (session.error) return <main className="connection-error-screen"><section className="connection-error-card">
    <span className="connection-error-icon">!</span><p className="eyebrow">SENTINEL API</p>
    <h1>No se pudo validar la sesión</h1><p>{session.error.message}</p><a className="button button-secondary" href="/administration">Reintentar</a>
  </section></main>;
  if (!session.data) return <LoginForm />;
  if (session.data.role !== "admin") return <main className="connection-error-screen"><section className="connection-error-card">
    <span className="connection-error-icon">!</span><p className="eyebrow">ACCESO RESTRINGIDO</p>
    <h1>Administración</h1><p>Esta sección está disponible exclusivamente para administradores.</p><a className="button button-secondary" href="/">Volver al panel</a>
  </section></main>;
  const token = await sessionToken();
  if (!token) return <LoginForm />;

  const tab = ["users", "roles", "sessions", "audit"].includes(one(params.tab)) ? one(params.tab) : "users";
  const offset = int(one(params.offset), 0);
  const limit = 50;
  const usersQuery = {
    offset, limit,
    search: one(params.search) || undefined,
    role: ["viewer", "responder", "admin"].includes(one(params.role)) ? one(params.role) as "viewer" | "responder" | "admin" : undefined,
    active: one(params.active) === "true" ? true : one(params.active) === "false" ? false : undefined,
    sort_by: (one(params.sort_by) === "created_at" || one(params.sort_by) === "last_login_at" ? one(params.sort_by) : "username") as "username" | "created_at" | "last_login_at",
    sort_order: one(params.sort_order) === "desc" ? "desc" as const : "asc" as const,
  };
  const sessionUserId = int(one(params.user_id), 0) || undefined;
  const sessionState = ["active", "expired", "revoked"].includes(one(params.state)) ? one(params.state) as "active" | "expired" | "revoked" : undefined;
  const fromLocal = one(params.since);
  const untilLocal = one(params.until);
  const auditQuery = {
    offset, limit,
    since: fromLocal ? `${fromLocal.length === 10 ? fromLocal + "T00:00" : fromLocal}:00Z` : undefined,
    until: untilLocal ? `${untilLocal.length === 10 ? untilLocal + "T23:59" : untilLocal}:00Z` : undefined,
    user_id: sessionUserId,
    action: one(params.action) || undefined,
    outcome: ["success", "failure", "expired", "rejected"].includes(one(params.outcome)) ? one(params.outcome) as "success" | "failure" | "expired" | "rejected" : undefined,
    resource_type: one(params.resource_type) || undefined,
    resource_id: one(params.resource_id) || undefined,
    sort_order: "desc" as const,
  };
  const emptyResult = { data: null, error: null } as const;
  const [users, roles, sessions, audit] = await Promise.all([
    tab === "users" ? administrationUsers(token, usersQuery) : Promise.resolve(emptyResult),
    tab === "roles" ? administrationRoles(token) : Promise.resolve(emptyResult),
    tab === "sessions" ? administrationSessions(token, { offset, limit, user_id: sessionUserId, state: sessionState, sort_order: "desc" }) : Promise.resolve(emptyResult),
    tab === "audit" ? administrationAudit(token, auditQuery) : Promise.resolve(emptyResult),
  ]);
  return <AdministrationView user={session.data} tab={tab} notice={one(params.notice)}
    users={users} roles={roles} sessions={sessions} audit={audit}
    filters={{ search: one(params.search), role: one(params.role), active: one(params.active), state: one(params.state),
      user_id: one(params.user_id), since: fromLocal, until: untilLocal, action: one(params.action),
      outcome: one(params.outcome), resource_type: one(params.resource_type), sort_by: one(params.sort_by),
      resource_id: one(params.resource_id),
      sort_order: one(params.sort_order) }} />;
}
