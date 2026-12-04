import type { DimensionCount, TimelinePoint } from "../lib/api";

const palette = ["#6bb9c1", "#8299d6", "#75b39b", "#c7a66c", "#a78ac5", "#6b9fd0", "#b67f85", "#8aaf76"];

export function severityColor(value: string): string {
  if (value.toLowerCase() === "unknown") return "#6b7686";
  let hash = 0;
  for (let i = 0; i < value.length; i += 1) hash = (hash * 31 + value.charCodeAt(i)) | 0;
  return palette[Math.abs(hash) % palette.length];
}

function compactNumber(value: number): string {
  return new Intl.NumberFormat("es-MX", { notation: value > 9999 ? "compact" : "standard", maximumFractionDigits: 1 }).format(value);
}

function bucketLabel(value: string, bucket: "hour" | "day"): string {
  const date = new Date(value);
  return new Intl.DateTimeFormat("es-MX", bucket === "hour"
    ? { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "America/Mexico_City" }
    : { day: "2-digit", month: "short", timeZone: "America/Mexico_City" }).format(date);
}

export function TimelineChart({ points, bucket }: { points: TimelinePoint[]; bucket: "hour" | "day" }) {
  const current = points.filter((point) => point.period === "current");
  const times = Array.from(new Set(current.map((point) => point.bucket_time))).sort();
  const severities = Array.from(new Set(current.map((point) => point.severity ?? "unknown")))
    .sort((a, b) => a === "unknown" ? 1 : b === "unknown" ? -1 : a.localeCompare(b, "en", { numeric: true }));
  if (times.length === 0) return <div className="empty-chart"><span className="empty-chart-mark">⌁</span><strong>Sin eventos en este intervalo</strong><span>No hay actividad para representar.</span></div>;

  const grouped = new Map<string, Map<string, number>>();
  for (const point of current) {
    const levels = grouped.get(point.bucket_time) ?? new Map<string, number>();
    const severity = point.severity ?? "unknown";
    levels.set(severity, (levels.get(severity) ?? 0) + point.count);
    grouped.set(point.bucket_time, levels);
  }
  const totals = times.map((time) => Array.from(grouped.get(time)?.values() ?? []).reduce((sum, value) => sum + value, 0));
  const max = Math.max(...totals, 1);
  const maxBarWidth = Math.min(30, Math.max(9, 600 / times.length - 8));
  const left = 54, right = 18, top = 16, bottom = 42, width = 820, height = 260;
  const chartWidth = width - left - right, chartHeight = height - top - bottom;
  const step = chartWidth / times.length;
  const labelEvery = Math.max(1, Math.ceil(times.length / 7));
  const gridValues = [0, Math.round(max / 2), max].filter((value, index, arr) => arr.indexOf(value) === index);
  return <div className="chart-wrap">
    <svg className="timeline-svg" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Eventos por intervalo y severidad">
      {gridValues.map((value) => {
        const y = top + chartHeight - (value / max) * chartHeight;
        return <g key={value}><line x1={left} y1={y} x2={width - right} y2={y} className="chart-grid" />
          <text x={left - 12} y={y + 4} textAnchor="end" className="chart-axis-label">{compactNumber(value)}</text></g>;
      })}
      {times.map((time, index) => {
        const values = grouped.get(time) ?? new Map<string, number>();
        const total = totals[index];
        const x = left + index * step + (step - maxBarWidth) / 2;
        let y = top + chartHeight;
        return <g key={time}>
          {severities.map((severity) => {
            const count = values.get(severity) ?? 0;
            if (!count) return null;
            const segmentHeight = (count / max) * chartHeight;
            y -= segmentHeight;
            return <rect key={severity} x={x} y={y} width={maxBarWidth} height={Math.max(segmentHeight, 1)} rx="3"
              fill={severityColor(severity)} className="bar-segment"><title>{`${bucketLabel(time, bucket)} · ${severity}: ${count} eventos`}</title></rect>;
          })}
          {index % labelEvery === 0 && <text x={x + maxBarWidth / 2} y={height - 13} textAnchor="middle" className="chart-axis-label">{bucketLabel(time, bucket)}</text>}
          <title>{`${bucketLabel(time, bucket)} · ${total} eventos`}</title>
        </g>;
      })}
    </svg>
    <div className="chart-legend" aria-label="Leyenda de severidad">
      {severities.map((value) => <span key={value}><i style={{ backgroundColor: severityColor(value) }} />{value === "unknown" ? "Sin severidad" : `Nivel ${value}`}</span>)}
    </div>
  </div>;
}

export function SeverityDonut({ items }: { items: DimensionCount[] }) {
  const visible = items.filter((item) => item.count > 0);
  const total = visible.reduce((sum, item) => sum + item.count, 0);
  if (!total) return <div className="empty-inline">Sin datos de severidad para este intervalo.</div>;
  const radius = 44, circumference = 2 * Math.PI * radius;
  let offset = 0;
  return <div className="severity-chart">
    <div className="donut-holder">
      <svg viewBox="0 0 120 120" role="img" aria-label="Distribución de eventos por severidad">
        <circle cx="60" cy="60" r={radius} fill="none" stroke="#202a38" strokeWidth="12" />
        {visible.map((item) => {
          const length = (item.count / total) * circumference;
          const element = <circle key={item.value} cx="60" cy="60" r={radius} fill="none" stroke={severityColor(item.value)}
            strokeWidth="12" strokeDasharray={`${length} ${circumference - length}`} strokeDashoffset={-offset}
            transform="rotate(-90 60 60)" className="donut-segment"><title>{`${item.value}: ${item.count} eventos`}</title></circle>;
          offset += length;
          return element;
        })}
        <text x="60" y="57" textAnchor="middle" className="donut-total">{compactNumber(total)}</text>
        <text x="60" y="73" textAnchor="middle" className="donut-caption">eventos</text>
      </svg>
    </div>
    <div className="severity-legend">
      {[...visible].sort((a, b) => b.count - a.count).map((item) => <div className="severity-legend-row" key={item.value}>
        <span className="legend-name"><i style={{ backgroundColor: severityColor(item.value) }} />{item.value === "unknown" ? "Sin severidad" : `Nivel ${item.value}`}</span>
        <strong>{compactNumber(item.count)}</strong>
        <small>{Math.round((item.count / total) * 100)}%</small>
      </div>)}
    </div>
  </div>;
}
