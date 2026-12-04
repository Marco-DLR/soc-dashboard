export default function AdministrationLoading() {
  return <div className="app-shell"><main className="main-area admin-main">
    <header className="topbar"><div><div className="skeleton-block skeleton-title" /><div className="skeleton-block skeleton-subtitle" /></div></header>
    <div className="admin-tabs" aria-hidden="true">{[0, 1, 2, 3].map((value) => <div className="skeleton-block skeleton-subtitle" key={value} />)}</div>
    <section className="admin-panel"><div className="skeleton-block skeleton-title" />
      <div className="infra-table-skeleton">{Array.from({ length: 7 }, (_, index) => <div key={index} />)}</div>
    </section>
  </main></div>;
}
