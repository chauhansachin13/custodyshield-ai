import React from 'react';

export function CircularGauge({
  value,
  max = 100,
  label,
  color = '#38bdf8',
  suffix = '%',
  size = 64,
}: {
  value: number;
  max?: number;
  label?: string;
  color?: string;
  suffix?: string;
  size?: number;
}) {
  const pct = Math.max(0, Math.min(1, value / Math.max(max, 1e-6)));
  const r = (size - 10) / 2;
  const circ = 2 * Math.PI * r;
  const dash = circ * pct;

  return (
    <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center', gap: 2 }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="#162640" strokeWidth="6" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth="6"
          strokeLinecap="round"
          strokeDasharray={`${dash} ${circ}`}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
        <text
          x="50%"
          y="53%"
          textAnchor="middle"
          fill="#edf4fc"
          fontSize={size > 70 ? '13' : '11'}
          fontWeight="700"
        >
          {Math.round(pct * 100)}
          {suffix}
        </text>
      </svg>
      {label && <span className="kpi-sub">{label}</span>}
    </div>
  );
}

export function HorizontalMetricBar({
  label,
  value,
  max = 100,
  display,
  color = 'linear-gradient(90deg, #0284c7, #38bdf8)',
}: {
  label: string;
  value: number;
  max?: number;
  display: string;
  color?: string;
}) {
  const widthPct = Math.max(2, Math.min(100, (value / Math.max(max, 1e-6)) * 100));
  return (
    <div className="bar-row">
      <span style={{ color: '#cbd5e1', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{label}</span>
      <div className="bar-track">
        <div className="bar-fill" style={{ width: `${widthPct}%`, background: color }} />
      </div>
      <strong style={{ textAlign: 'right', color: '#edf4fc' }}>{display}</strong>
    </div>
  );
}

export function SqlComparisonBars({ comparisons }: { comparisons: any[] }) {
  if (!comparisons?.length) return <p className="kpi-sub">Run SQL benchmark to populate comparison chart.</p>;
  const maxBefore = Math.max(...comparisons.map((c) => Number(c.before?.execution_time_ms || 1)), 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {comparisons.map((c) => {
        const beforeMs = Number(c.before?.execution_time_ms || 0);
        const afterMs = Number(c.after?.execution_time_ms || 0);
        const beforePct = Math.max(4, (beforeMs / maxBefore) * 100);
        const afterPct = Math.max(2, (afterMs / maxBefore) * 100);
        return (
          <div key={c.id} style={{ padding: '10px 12px', borderRadius: 10, background: '#081221', border: '1px solid #1e3354' }}>
            <div className="row-gap" style={{ justifyContent: 'space-between', marginBottom: 6 }}>
              <div>
                <strong style={{ fontSize: '0.83rem' }}>{c.id}</strong>
                <div className="kpi-sub">{c.after?.node_type}</div>
              </div>
              <span className="badge badge-COMPLIANT">{c.speedup_x}x faster</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '60px 1fr 68px', alignItems: 'center', gap: 8, marginBottom: 4, fontSize: '0.75rem' }}>
              <span className="kpi-sub">Before</span>
              <div className="bar-track"><div className="bar-fill" style={{ width: `${beforePct}%`, background: '#ef4444' }} /></div>
              <span style={{ textAlign: 'right' }}>{beforeMs.toFixed(2)} ms</span>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '60px 1fr 68px', alignItems: 'center', gap: 8, fontSize: '0.75rem' }}>
              <span className="kpi-sub">After</span>
              <div className="bar-track"><div className="bar-fill" style={{ width: `${afterPct}%`, background: '#10b981' }} /></div>
              <span style={{ textAlign: 'right', color: '#6ee7b7' }}>{afterMs.toFixed(3)} ms</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}
