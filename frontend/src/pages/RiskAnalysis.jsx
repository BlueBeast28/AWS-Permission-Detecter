import { Link } from 'react-router-dom';
import LoadingSpinner from '../components/LoadingSpinner.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import EmptyState from '../components/EmptyState.jsx';
import RiskBadge from '../components/RiskBadge.jsx';
import DemoBanner from '../components/DemoBanner.jsx';
import BarList from '../components/BarList.jsx';
import { useAsync } from '../hooks/useAsync.js';
import { getDriftSummary, getScoringModel } from '../services/driftService.js';
import { SEVERITIES, typeLabel } from '../utils/format.js';

function ScoreHistogram({ buckets }) {
  const max = Math.max(1, ...buckets.map((b) => b.count));
  return (
    <div className="histogram" role="img" aria-label="Risk score distribution">
      {buckets.map((b) => (
        <div key={b.label} className="histogram-col" title={`${b.label}: ${b.count}`}>
          <span className="histogram-count">{b.count || ''}</span>
          <span className={`histogram-bar band-${b.min >= 90 ? 'critical' : b.min >= 70 ? 'high' : b.min >= 40 ? 'medium' : 'low'}`} style={{ '--bar-pct': `${(b.count / max) * 100}%` }} />
          <span className="histogram-label">{b.label}</span>
        </div>
      ))}
    </div>
  );
}

export default function RiskAnalysis() {
  const summary = useAsync((opts) => getDriftSummary(undefined, opts), []);
  const model = useAsync((opts) => getScoringModel(opts), []);

  if (summary.loading && !summary.data) return <LoadingSpinner label="Loading risk analysis…" />;
  if (summary.error && !summary.data) return <ErrorMessage error={summary.error} title="Could not load risk analysis" onRetry={summary.reload} />;

  const s = summary.data;
  const total = s.totals.findings;
  const severityItems = SEVERITIES.map((sev) => ({ key: sev, label: sev, value: s.bySeverity[sev], className: `fill-${sev}` }));
  const typeItems = Object.entries(s.byType)
    .sort((a, b) => b[1] - a[1])
    .map(([type, count]) => ({ key: type, label: typeLabel(type), value: count, className: 'fill-accent' }));

  return (
    <div className="page">
      <DemoBanner show={s.isDemoData} />
      {total === 0 ? (
        <EmptyState
          title="No findings to analyze"
          message="Risk analysis uses the latest snapshot's comparison and posture reports. Collect or compare snapshots first."
          action={<Link to="/snapshots" className="btn btn-primary">Go to snapshots</Link>}
        />
      ) : (
        <>
          <div className="dashboard-grid">
            <section className="panel">
              <div className="panel-header"><h2>Severity distribution</h2><span className="muted small">{total} findings</span></div>
              <BarList items={severityItems} total={total} />
            </section>
            <section className="panel">
              <div className="panel-header"><h2>Finding categories</h2></div>
              <BarList items={typeItems} total={total} />
              <p className="muted small">{s.byCategory.drift} drift · {s.byCategory.posture} posture · {s.totals.uncertain} with uncertainty</p>
            </section>
            <section className="panel span-2">
              <div className="panel-header"><h2>Risk score distribution</h2></div>
              <ScoreHistogram buckets={s.scoreDistribution} />
            </section>
            <section className="panel span-2">
              <div className="panel-header"><h2>Highest-risk roles</h2></div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr><th scope="col">Role</th><th scope="col">Highest severity</th><th scope="col" className="num">Max score</th><th scope="col" className="num">Findings</th></tr>
                  </thead>
                  <tbody>
                    {s.topRoles.map((r) => (
                      <tr key={r.roleName}>
                        <td><Link className="link mono" to={`/roles/${encodeURIComponent(r.roleName)}`}>{r.roleName}</Link></td>
                        <td><RiskBadge severity={r.severity} /></td>
                        <td className="num"><span className="score">{r.maxScore}</span></td>
                        <td className="num"><Link className="link" to={`/findings?role=${encodeURIComponent(r.roleName)}`}>{r.findingCount}</Link></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        </>
      )}

      <section className="panel">
        <div className="panel-header"><h2>How scores are calculated</h2></div>
        {model.error && <ErrorMessage error={model.error} title="Could not load the scoring model" onRetry={model.reload} />}
        {model.loading && !model.data && <LoadingSpinner inline label="Loading scoring model…" />}
        {model.data && (
          <>
            <p><code>{model.data.formula}</code></p>
            <p className="small">
              Confidence multipliers: high {model.data.confidence_multipliers.high}, medium {model.data.confidence_multipliers.medium}, low {model.data.confidence_multipliers.low}.
              Severity bands: critical ≥ {model.data.thresholds.critical}, high ≥ {model.data.thresholds.high}, medium ≥ {model.data.thresholds.medium}, low ≥ 1, informational = 0.
              Thresholds are configurable on the Settings page.
            </p>
            <p className="notice">{model.data.disclaimer} Exact comparisons of normalized snapshots are deterministic; wildcard, ARN and condition reasoning is heuristic and labelled as such on each finding.</p>
            <div className="table-wrap">
              <table className="data-table compact">
                <thead>
                  <tr><th scope="col">Factor</th><th scope="col" className="num">Points</th><th scope="col">Meaning</th></tr>
                </thead>
                <tbody>
                  {model.data.factors.map((f) => (
                    <tr key={f.id}>
                      <td>{f.label}</td>
                      <td className="num">{f.points}</td>
                      <td className="small">{f.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
