import { Dashboard } from "./components/dashboard";
import { LoginForm } from "./components/login-form";
import { currentUser, dashboardData, sessionToken } from "./lib/api";

type Range = "24h" | "7d" | "30d";
const intervals: Record<Range, number> = { "24h": 24, "7d": 24 * 7, "30d": 24 * 30 };

export default async function Home({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const query = await searchParams;
  const selected = query.range;
  const range: Range = selected === "7d" || selected === "30d" ? selected : "24h";
  const to = new Date();
  const from = new Date(to.getTime() - intervals[range] * 60 * 60 * 1000);

  const session = await currentUser();
  if (session.error) return <main className="connection-error-screen">
    <div className="connection-error-card"><span className="connection-error-icon">!</span><p className="eyebrow">SENTINEL API</p>
      <h1>No se pudo validar la sesión</h1><p>{session.error.message}</p><a className="button button-secondary" href="/">Reintentar</a>
    </div>
  </main>;
  if (!session.data) return <LoginForm />;

  const token = await sessionToken();
  if (!token) return <LoginForm />;
  const data = await dashboardData(token, from, to);
  return <Dashboard user={session.data} data={data} from={from} to={to} range={range} />;
}
