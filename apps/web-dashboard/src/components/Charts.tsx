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
        <text x="50%" y="53%" textAnchor="middle" fill="#edf4fc" fontSize={size > 70 ? '13' : '11'} fontWeight="700">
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

export function DailyTelemetryChart({ data }: { data: any[] }) {
  if (!data?.length) return <p className="kpi-sub">Loading 30-day materialized view telemetry...</p>;
  const w = 720;
  const h = 165;
  const padL = 38;
  const padR = 16;
  const padT = 16;
  const padB = 26;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;

  const maxReq = Math.max(...data.map((d) => Number(d.total_requests || 1)), 1);
  const maxAnom = Math.max(...data.map((d) => Number(d.auth_failures || 0) + Number(d.privilege_escalations || 0)), 1);

  const reqPts = data.map((d, i) => {
    const x = padL + (i / Math.max(data.length - 1, 1)) * innerW;
    const y = padT + innerH - (Number(d.total_requests || 0) / maxReq) * innerH;
    return [x, y] as const;
  });

  const anomPts = data.map((d, i) => {
    const val = Number(d.auth_failures || 0) + Number(d.privilege_escalations || 0);
    const x = padL + (i / Math.max(data.length - 1, 1)) * innerW;
    const y = padT + innerH - (val / maxAnom) * (innerH * 0.72);
    return [x, y] as const;
  });

  const reqLine = reqPts.map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
  const reqArea = `${padL},${padT + innerH} ${reqLine} ${padL + innerW},${padT + innerH}`;
  const anomLine = anomPts.map((p) => `${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');

  return (
    <div style={{ width: '100%', overflowX: 'auto' }}>
      <svg viewBox={`0 0 ${w} ${h}`} style={{ width: '100%', height: 'auto', minWidth: 420 }}>
        <defs>
          <linearGradient id="reqFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.35" />
            <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.02" />
          </linearGradient>
        </defs>
        {[0, 0.5, 1].map((t) => {
          const y = padT + t * innerH;
          return <line key={t} x1={padL} y1={y} x2={w - padR} y2={y} stroke="#1e3354" strokeDasharray="3 3" />;
        })}
        <polygon points={reqArea} fill="url(#reqFill)" />
        <polyline fill="none" stroke="#38bdf8" strokeWidth="2.2" points={reqLine} />
        <polyline fill="none" stroke="#f59e0b" strokeWidth="2" strokeDasharray="4 2" points={anomLine} />
        <text x={padL} y={h - 6} fill="#8ea5c4" fontSize="10">{data[0]?.day}</text>
        <text x={w / 2} y={h - 6} textAnchor="middle" fill="#8ea5c4" fontSize="10">
          {data[Math.floor(data.length / 2)]?.day}
        </text>
        <text x={w - padR} y={h - 6} textAnchor="end" fill="#8ea5c4" fontSize="10">{data[data.length - 1]?.day}</text>
        <text x={4} y={padT + 8} fill="#8ea5c4" fontSize="10">{Math.round(maxReq / 1000)}k</text>
      </svg>
      <div className="row-gap kpi-sub" style={{ justifyContent: 'flex-end', marginTop: 2 }}>
        <span style={{ color: '#38bdf8' }}>— Daily API Volume</span>
        <span style={{ color: '#f59e0b' }}>-- Auth Failures &amp; Escalations</span>
      </div>
    </div>
  );
}

export function SqlComparisonBars({ comparisons }: { comparisons: any[] }) {
  if (!comparisons?.length) return <p className="kpi-sub">Run SQL benchmark to populate comparison chart.</p>;
  const maxBefore = Math.max(...comparisons.map((c) => Number(c.before?.execution_time_ms || 1)), 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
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

export function FormattedCopilotMessage({
  content,
  citations,
  onSelectCitation,
}: {
  content: string;
  citations?: any[];
  onSelectCitation?: (doc: any) => void;
}) {
  const lines = content.split('\n');
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
      {lines.map((line, i) => {
        if (!line.trim()) return null;
        if (line.startsWith('### ')) {
          return <strong key={i} style={{ color: '#38bdf8', fontSize: '0.88rem', marginTop: 2 }}>{line.replace(/^###\s+/, '')}</strong>;
        }
        const parts = line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
        return (
          <div key={i} style={{ lineHeight: 1.45 }}>
            {parts.map((part, j) => {
              if (part.startsWith('**') && part.endsWith('**')) {
                return <strong key={j}>{part.slice(2, -2)}</strong>;
              }
              if (part.startsWith('`') && part.endsWith('`')) {
                return <span key={j} className="pill-code">{part.slice(1, -1)}</span>;
              }
              return <span key={j}>{part}</span>;
            })}
          </div>
        );
      })}
      {citations && citations.length > 0 && (
        <div className="row-gap" style={{ marginTop: 6 }}>
          {citations.map((doc: any) => (
            <button key={doc.doc_id} className="citation-chip" onClick={() => onSelectCitation?.(doc)}>
              [{doc.doc_id}] ({Math.round((doc.score || 0) * 100)}%)
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
