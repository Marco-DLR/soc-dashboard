"use client";

import type { FormEvent, ReactNode } from "react";
import { useFormStatus } from "react-dom";
import type { AdminPage, AdminRole, AdminSession, AdminUser, AuditEvent, Result, User } from "../lib/api";
import { Sidebar } from "../components/sidebar";
import { createUserAction, revokeSessionAction, revokeUserSessionsAction, updateUserAction } from "./actions";

type Tab = "users" | "roles" | "sessions" | "audit";
type Props = {
  user: User; tab: string; notice: string;
  users: Result<AdminPage<AdminUser>>; roles: Result<{ items: AdminRole[] }>;
  sessions: Result<AdminPage<AdminSession>>; audit: Result<AdminPage<AuditEvent>>;
  filters: Record<string, string>;
};
const date = (value: string | null | undefined) => value ? new Intl.DateTimeFormat("es-MX", {
  dateStyle: "medium", timeStyle: "short", timeZone: "America/Mexico_City",
}).format(new Date(value)) : "No disponible";
const labels: Record<string, string> = {
  created: "Usuario creado.", updated: "Cambios guardados.", revoked: "Sesión revocada.",
  session_expired: "La sesión expiró. Inicia sesión de nuevo.", forbidden: "Acceso denegado.",
  conflict: "La operación no se pudo aplicar por una regla de seguridad o un dato duplicado.",
  invalid: "Revisa los datos del formulario.", unavailable: "No se pudo completar la operación. Revisa la conexión e inténtalo de nuevo.",
};

function SubmitButton({ children }: { children: ReactNode }) {
  const { pending } = useFormStatus();
  return <button className="button button-primary admin-submit" disabled={pending} type="submit">{pending ? "Procesando…" : children}</button>;
}

function ConfirmForm({ children, confirm, action, className }: {
  children: ReactNode; confirm?: string; action: (form: FormData) => void | Promise<void>; className?: string;
}) {
  function onSubmit(event: FormEvent<HTMLFormElement>) {
    if (confirm && !window.confirm(confirm)) event.preventDefault();
  }
  return <form action={action} onSubmit={onSubmit} className={className}>{children}</form>;
}

function ErrorState({ error }: { error: Result<unknown>["error"] }) {
  if (!error) return null;
  return <div className="admin-alert" role="alert"><strong>{error.kind === "forbidden" ? "Acceso denegado" : "Consulta no disponible"}</strong><p>{error.message}</p></div>;
}

function Pagination({ tab, data, filters }: { tab: Tab; data: AdminPage<unknown>; filters: Record<string, string> }) {
  const first = Math.max(0, data.offset - data.limit);
  const next = data.offset + data.limit;
  const url = (offset: number) => {
    const query = new URLSearchParams({ tab, offset: String(offset) });
    Object.entries(filters).forEach(([key, value]) => { if (value) query.set(key, value); });
    return `/administration?${query.toString()}`;
  };
  return <div className="admin-pagination"><span>{data.total ? `${data.offset + 1}–${Math.min(next, data.total)} de ${data.total}` : "0 resultados"}</span>
    <div><a className={`button button-secondary${data.offset === 0 ? " is-disabled" : ""}`} aria-disabled={data.offset === 0} href={url(first)}>Anterior</a>
      <a className={`button button-secondary${next >= data.total ? " is-disabled" : ""}`} aria-disabled={next >= data.total} href={url(next)}>Siguiente</a></div></div>;
}

function UsersSection({ data, filters, currentUserId }: { data: Result<AdminPage<AdminUser>>; filters: Record<string, string>; currentUserId: number }) {
  return <section className="admin-panel">
    <div className="admin-section-heading"><div><span className="eyebrow">CUENTAS HUMANAS</span><h2>Usuarios</h2></div><span>Contraseñas protegidas con Argon2id</span></div>
    <ErrorState error={data.error} />
    <form action="/administration" method="get" className="admin-filter-form">
      <input type="hidden" name="tab" value="users" />
      <label>Buscar usuario<input name="search" defaultValue={filters.search} maxLength={320} placeholder="Nombre de usuario" /></label>
      <label>Rol<select name="role" defaultValue={filters.role}><option value="">Todos</option><option value="viewer">viewer</option><option value="responder">responder</option><option value="admin">admin</option></select></label>
      <label>Estado<select name="active" defaultValue={filters.active}><option value="">Todos</option><option value="true">Activo</option><option value="false">Desactivado</option></select></label>
      <label>Orden<select name="sort_by" defaultValue={filters.sort_by || "username"}><option value="username">Usuario</option><option value="created_at">Creación</option><option value="last_login_at">Último acceso</option></select></label>
      <label>Dirección<select name="sort_order" defaultValue={filters.sort_order || "asc"}><option value="asc">Ascendente</option><option value="desc">Descendente</option></select></label>
      <button className="button button-secondary" type="submit">Aplicar</button>
    </form>
    {data.data && (data.data.items.length ? <div className="admin-table-scroll"><table className="admin-table"><thead><tr><th>Usuario</th><th>Rol</th><th>Estado</th><th>Creado</th><th>Último acceso</th><th>Última actividad</th><th>Administrar</th></tr></thead><tbody>
      {data.data.items.map((item) => <tr key={item.id}>
        <td><strong>{item.username}</strong><small>ID {item.id}</small></td><td><span className="admin-role-pill">{item.role}</span></td>
        <td><span className={`admin-state${item.is_active ? " is-active" : ""}`}>{item.is_active ? "Activo" : "Desactivado"}</span></td>
        <td>{date(item.created_at)}</td><td>{date(item.last_login_at)}</td><td>{date(item.last_activity_at)}</td>
        <td><div className="admin-row-actions">
          <form action={updateUserAction} className="admin-edit-form">
            <input type="hidden" name="user_id" value={item.id} /><input type="hidden" name="is_active" value={String(item.is_active)} />
            <input aria-label={`Nombre de ${item.username}`} name="username" defaultValue={item.username} required maxLength={320} />
            <select aria-label={`Rol de ${item.username}`} name="role" defaultValue={item.role}><option value="viewer">viewer</option><option value="responder">responder</option><option value="admin">admin</option></select>
            <SubmitButton>Guardar</SubmitButton>
          </form>
          {item.id !== currentUserId && <ConfirmForm action={updateUserAction} className="admin-inline-form"
            confirm={item.is_active ? `¿Desactivar a ${item.username}? Se revocarán sus sesiones.` : `¿Activar a ${item.username}?`}>
            <input type="hidden" name="user_id" value={item.id} /><input type="hidden" name="username" value={item.username} />
            <input type="hidden" name="role" value={item.role} /><input type="hidden" name="is_active" value={String(!item.is_active)} />
            <SubmitButton>{item.is_active ? "Desactivar" : "Activar"}</SubmitButton>
          </ConfirmForm>}
        </div></td>
      </tr>)}</tbody></table></div> : <div className="admin-empty">No hay usuarios que coincidan con estos filtros.</div>)}
    {data.data && <Pagination tab="users" data={data.data} filters={filters} />}
    <div className="admin-create-block"><div className="admin-section-heading"><div><span className="eyebrow">ALTA CONTROLADA</span><h3>Crear usuario</h3></div><span>No existe registro público</span></div>
      <form action={createUserAction} className="admin-create-form">
        <label htmlFor="new-username">Nombre de usuario<input id="new-username" name="username" required minLength={1} maxLength={320} autoComplete="off" /></label>
        <label htmlFor="new-password">Contraseña inicial<input id="new-password" name="password" type="password" required minLength={12} maxLength={128} autoComplete="new-password" /><small>Mínimo 12 caracteres. No se mostrará ni registrará.</small></label>
        <label htmlFor="new-role">Rol<select id="new-role" name="role" defaultValue="viewer"><option value="viewer">viewer</option><option value="responder">responder</option><option value="admin">admin</option></select></label>
        <SubmitButton>Crear usuario</SubmitButton>
      </form>
    </div>
  </section>;
}

function RolesSection({ data }: { data: Result<{ items: AdminRole[] }> }) {
  return <section className="admin-panel"><div className="admin-section-heading"><div><span className="eyebrow">RBAC DEL BACKEND</span><h2>Roles y permisos</h2></div><span>Permisos definidos por las dependencias actuales</span></div>
    <ErrorState error={data.error} />
    {data.data && <div className="admin-role-grid">{data.data.items.map((role) => <article className="admin-role-card" key={role.role}>
      <span className="admin-role-pill">{role.role}</span><p>{role.description}</p><h3>Permisos efectivos</h3>
      <ul>{role.permissions.map((permission) => <li key={permission}><code>{permission}</code></li>)}</ul>
    </article>)}</div>}
  </section>;
}

function SessionsSection({ data, filters }: { data: Result<AdminPage<AdminSession>>; filters: Record<string, string> }) {
  return <section className="admin-panel"><div className="admin-section-heading"><div><span className="eyebrow">SESIONES HUMANAS</span><h2>Sesiones</h2></div><span>El servidor invalida la sesión; no depende de borrar cookies</span></div>
    <ErrorState error={data.error} />
    <form action="/administration" method="get" className="admin-filter-form"><input type="hidden" name="tab" value="sessions" />
      <label>ID usuario<input name="user_id" inputMode="numeric" pattern="[0-9]*" defaultValue={filters.user_id} /></label>
      <label>Estado<select name="state" defaultValue={filters.state}><option value="">Todos</option><option value="active">Activas</option><option value="expired">Expiradas</option><option value="revoked">Revocadas</option></select></label>
      <button className="button button-secondary" type="submit">Filtrar</button>
    </form>
    {data.data && (data.data.items.length ? <div className="admin-table-scroll"><table className="admin-table"><thead><tr><th>Usuario</th><th>Sesión</th><th>Estado</th><th>Creación</th><th>Expiración</th><th>Última actividad</th><th>Acciones</th></tr></thead><tbody>
      {data.data.items.map((item) => <tr key={item.id}><td><strong>{item.username}</strong><small>ID {item.user_id}</small></td><td><code title={item.id}>{item.id.slice(0, 8)}…</code></td>
        <td><span className={`admin-state${item.state === "active" ? " is-active" : ""}`}>{item.state === "active" ? "Activa" : item.state === "expired" ? "Expirada" : "Revocada"}</span></td>
        <td>{date(item.created_at)}</td><td>{date(item.expires_at)}</td><td>{date(item.last_seen_at)}</td><td><div className="admin-row-actions">
          {item.state === "active" && <ConfirmForm action={revokeSessionAction} confirm={`¿Revocar esta sesión de ${item.username}?`}><input type="hidden" name="session_id" value={item.id} /><SubmitButton>Revocar</SubmitButton></ConfirmForm>}
          <ConfirmForm action={revokeUserSessionsAction} confirm={`¿Revocar todas las sesiones activas de ${item.username}?`}><input type="hidden" name="user_id" value={item.user_id} /><SubmitButton>Todas del usuario</SubmitButton></ConfirmForm>
        </div></td></tr>)}</tbody></table></div> : <div className="admin-empty">No hay sesiones para los filtros seleccionados.</div>)}
    {data.data && <Pagination tab="sessions" data={data.data} filters={filters} />}
  </section>;
}

function AuditSection({ data, filters }: { data: Result<AdminPage<AuditEvent>>; filters: Record<string, string> }) {
  return <section className="admin-panel"><div className="admin-section-heading"><div><span className="eyebrow">REGISTRO DE SOLO LECTURA</span><h2>Auditoría</h2></div><span>Fechas en UTC · presentación CDMX</span></div>
    <ErrorState error={data.error} />
    <form action="/administration" method="get" className="admin-filter-form"><input type="hidden" name="tab" value="audit" />
      <label>Desde UTC<input name="since" type="datetime-local" defaultValue={filters.since} /></label><label>Hasta UTC<input name="until" type="datetime-local" defaultValue={filters.until} /></label>
      <label>ID de usuario<input name="user_id" inputMode="numeric" pattern="[0-9]*" defaultValue={filters.user_id} /></label>
      <label>Acción<input name="action" maxLength={40} defaultValue={filters.action} /></label>
      <label>Resultado<select name="outcome" defaultValue={filters.outcome}><option value="">Todos</option><option value="success">Correcta</option><option value="failure">Fallida</option><option value="expired">Expirada</option><option value="rejected">Rechazada</option></select></label>
      <label>Recurso<input name="resource_type" maxLength={40} defaultValue={filters.resource_type} /></label>
      <label>ID recurso<input name="resource_id" maxLength={128} defaultValue={filters.resource_id} /></label>
      <button className="button button-secondary" type="submit">Filtrar</button>
    </form>
    {data.data && (data.data.items.length ? <div className="admin-table-scroll"><table className="admin-table"><thead><tr><th>Fecha (CDMX)</th><th>Usuario actor</th><th>Acción</th><th>Resultado</th><th>Recurso</th><th>ID recurso</th></tr></thead><tbody>
      {data.data.items.map((item) => <tr key={item.id}><td>{date(item.occurred_at)}</td><td>{item.actor_username ?? "No disponible"}</td><td><code>{item.action}</code></td>
        <td><span className={`admin-state${item.outcome === "success" ? " is-active" : ""}`}>{item.outcome}</span></td>
        <td>{item.resource_type ?? "No disponible"}</td><td><code>{item.resource_type === "session" && item.resource_id ? `${item.resource_id.slice(0, 8)}…` : item.resource_id ?? "—"}</code></td></tr>)}</tbody></table></div> : <div className="admin-empty">No hay eventos de auditoría para los filtros seleccionados.</div>)}
    {data.data && <Pagination tab="audit" data={data.data} filters={filters} />}
    <p className="admin-footnote">Las direcciones de origen sólo se conservan como hashes y no se muestran. Eventos históricos sin referencia de recurso aparecen como no disponible.</p>
  </section>;
}

export function AdministrationView(props: Props) {
  const tabs: { id: Tab; label: string; glyph: string }[] = [
    { id: "users", label: "Usuarios", glyph: "♙" }, { id: "roles", label: "Roles y permisos", glyph: "◇" },
    { id: "sessions", label: "Sesiones", glyph: "◷" }, { id: "audit", label: "Auditoría", glyph: "≋" },
  ];
  const notice = labels[props.notice];
  return <div className="app-shell"><Sidebar user={props.user} /><main className="main-area admin-main">
    <header className="topbar"><div className="topbar-left"><div className="breadcrumb"><span>Sentinel</span><span className="breadcrumb-sep">/</span><strong>Administration</strong></div>
      <h1>Administración</h1><p className="topbar-subtitle">Control de cuentas, sesiones y trazabilidad de acciones</p></div>
      <div className="topbar-right"><span className="user-avatar">{props.user.username.slice(0, 1).toUpperCase()}</span><span className="topbar-username">{props.user.username}</span></div></header>
    <div className="admin-content"><div className="admin-intro"><div><p className="eyebrow">CONTROL DE ACCESO</p><h2>Administración segura</h2><p>Acceso restringido a administradores · los cambios se aplican al confirmarlos en el servidor.</p></div><span className="admin-secure-pill">● RBAC activo</span></div>
      {notice && <div className={`admin-notice${["session_expired", "forbidden", "conflict", "invalid", "unavailable"].includes(props.notice) ? " is-error" : ""}`} role="status">{notice}</div>}
      <nav className="admin-tabs" aria-label="Secciones de administración">{tabs.map((tab) => <a key={tab.id} href={`/administration?tab=${tab.id}`} aria-current={props.tab === tab.id ? "page" : undefined} className={props.tab === tab.id ? "is-selected" : ""}><span>{tab.glyph}</span>{tab.label}</a>)}</nav>
      {props.tab === "users" && <UsersSection data={props.users} filters={props.filters} currentUserId={props.user.id} />}
      {props.tab === "roles" && <RolesSection data={props.roles} />}
      {props.tab === "sessions" && <SessionsSection data={props.sessions} filters={props.filters} />}
      {props.tab === "audit" && <AuditSection data={props.audit} filters={props.filters} />}
    </div>
  </main></div>;
}
