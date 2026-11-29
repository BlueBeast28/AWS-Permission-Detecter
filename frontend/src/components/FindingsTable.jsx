import { useNavigate } from 'react-router-dom';
import RiskBadge, { SourceBadge } from './RiskBadge.jsx';
import EmptyState from './EmptyState.jsx';
import { formatDateTime, typeLabel } from '../utils/format.js';

// Presentational table: receives findings as props, performs no requests.
export default function FindingsTable({ findings, compact = false, emptyTitle = 'No findings', emptyMessage }) {
  const navigate = useNavigate();
  if (!findings || findings.length === 0) {
    return <EmptyState title={emptyTitle} message={emptyMessage || 'Nothing matches the current view.'} compact />;
  }
  const open = (id) => navigate(`/findings/${id}`);

  return (
    <div className="table-wrap">
      <table className={`data-table${compact ? ' compact' : ''}`}>
        <thead>
          <tr>
            <th scope="col">Finding</th>
            <th scope="col">Role</th>
            {!compact && <th scope="col">Type</th>}
            <th scope="col">Severity</th>
            {!compact && <th scope="col" className="num">Score</th>}
            {!compact && <th scope="col">Detected</th>}
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => (
            <tr
              key={f.finding_id}
              className="clickable"
              tabIndex={0}
              onClick={() => open(f.finding_id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  open(f.finding_id);
                }
              }}
            >
              <td>
                <div className="cell-title">
                  {f.title}
                  {f.uncertain && <span className="tag tag-uncertain" title="Contains uncertainty; see details">uncertain</span>}
                  <SourceBadge source={f.source} />
                </div>
                {!compact && <div className="cell-sub">{f.what_changed}</div>}
              </td>
              <td className="mono">{f.role_name}</td>
              {!compact && <td><span className={`tag tag-${f.category}`}>{typeLabel(f.finding_type)}</span></td>}
              <td><RiskBadge severity={f.severity} score={compact ? f.risk_score : undefined} /></td>
              {!compact && <td className="num"><span className="score">{f.risk_score}</span></td>}
              {!compact && <td className="nowrap">{formatDateTime(f.detected_at)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
