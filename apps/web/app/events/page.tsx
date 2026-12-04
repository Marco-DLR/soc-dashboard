import { LoginForm } from "../components/login-form";
import { currentUser, eventDetailForFilters, eventSummaryForFilters, searchEventPage, sessionToken } from "../lib/api";
import { EventExplorer } from "./view";
import { parseEventExplorerQuery } from "./query";

export default async function EventsPage({ searchParams }: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const paramsObject = await searchParams;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(paramsObject)) {
    if (typeof value === "string") params.set(key, value);
  }
  const query = parseEventExplorerQuery(params);
  const session = await currentUser();
  if (session.error) return <main className="connection-error-screen"><div className="connection-error-card">
    <span className="connection-error-icon">!</span><p className="eyebrow">SENTINEL API</p>
    <h1>No se pudo validar la sesión</h1><p>{session.error.message}</p><a className="button button-secondary" href="/">Reintentar</a>
  </div></main>;
  if (!session.data) return <LoginForm />;
  const token = await sessionToken();
  if (!token) return <LoginForm />;

  if (query.error) {
    const error = { kind: "validation_error" as const, message: query.error };
    return <EventExplorer user={session.data} query={query} page={{ data: null, error }} summary={{ data: null, error }} detail={null} />;
  }

  const [page, summary, detail] = await Promise.all([
    searchEventPage(token, query.filters, { cursor: query.cursor, sort_order: query.form.sort_order }),
    eventSummaryForFilters(token, query.filters),
    query.eventId ? eventDetailForFilters(token, query.eventId, query.filters) : Promise.resolve(null),
  ]);
  return <EventExplorer user={session.data} query={query} page={page} summary={summary} detail={detail} />;
}
