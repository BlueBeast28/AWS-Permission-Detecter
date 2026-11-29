const LABELS = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', informational: 'Info' };

export default function RiskBadge({ severity, score }) {
  if (!severity) return <span className="badge badge-none">None</span>;
  return (
    <span className={`badge severity-${severity}`} title={`Severity: ${severity}${score !== undefined ? `, score ${score}/100` : ''}`}>
      {LABELS[severity] || severity}
      {score !== undefined && <span className="badge-score">{score}</span>}
    </span>
  );
}

export function SourceBadge({ source }) {
  if (source === 'demo') return <span className="badge badge-demo" title="Synthetic demo data">DEMO</span>;
  if (source === 'live') return <span className="badge badge-live" title="Collected from AWS">LIVE</span>;
  return null;
}
