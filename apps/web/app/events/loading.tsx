export default function EventsLoading() {
  return <main className="main-area events-main" aria-busy="true" aria-label="Cargando eventos">
    <header className="events-heading"><div className="skeleton-block skeleton-title" /><div className="skeleton-block skeleton-subtitle" /></header>
    <section className="event-filter-skeleton" aria-hidden="true"><div /><div /><div /><div /><div /><div /></section>
    <section className="event-table-skeleton" aria-hidden="true">{Array.from({ length: 8 }, (_, index) => <div key={index} />)}</section>
    <p className="sr-only">Cargando resultados de eventos…</p>
  </main>;
}
