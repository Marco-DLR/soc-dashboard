export default function InfrastructureLoading() {
  return <div className="app-shell"><main className="main-area"><header className="topbar"><div>
    <div className="skeleton-block skeleton-title" /><div className="skeleton-block skeleton-subtitle" />
  </div></header><section className="infra-summary-grid">{Array.from({ length: 6 }, (_, index) => <div className="infra-summary-card" key={index}><div className="skeleton-block skeleton-subtitle" /><div className="skeleton-block skeleton-title" /></div>)}</section>
  <div className="infra-table-skeleton">{Array.from({ length: 7 }, (_, index) => <div key={index} />)}</div></main></div>;
}
