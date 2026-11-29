import { useEffect, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import FindingsTable from '../components/FindingsTable.jsx';
import LoadingSpinner from '../components/LoadingSpinner.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import RiskBadge, { SourceBadge } from '../components/RiskBadge.jsx';
import JsonViewer from '../components/JsonViewer.jsx';
import DemoBanner from '../components/DemoBanner.jsx';
import Pagination from '../components/Pagination.jsx';
import { useAsync, useDebouncedValue } from '../hooks/useAsync.js';
import { getFinding, listFindings } from '../services/driftService.js';
import { CLASSIFICATION_LABELS, FINDING_TYPE_LABELS, SEVERITIES, formatDateTime, typeLabel } from '../utils/format.js';

const FILTER_KEYS = ['severity', 'type', 'category', 'role', 'from', 'to', 'scope', 'reportId'];

function FindingFilters({ params, setParam, onReset }) {
  const [role, setRole] = useState(params.get('role') || '');
  const debouncedRole = useDebouncedValue(role.trim(), 350);
  const from = params.get('from') || '';
  const to = params.get('to') || '';
  const dateError = from && to && from > to ? 'The start date must be before the end date.' : null;

  useEffect(() => {
    if ((params.get('role') || '') !== debouncedRole) setParam('role', debouncedRole);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debouncedRole]);

  return (
    <form className="filter-bar" onSubmit={(e) => e.preventDefault()} aria-label="Finding filters">
      <div className="form-field">
        <label htmlFor="f-severity">Severity</label>
        <select id="f-severity" value={params.get('severity') || ''} onChange={(e) => setParam('severity', e.target.value)}>
          <option value="">All</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </div>
      <div className="form-field">
        <label htmlFor="f-type">Finding type</label>
        <select id="f-type" value={params.get('type') || ''} onChange={(e) => setParam('type', e.target.value)}>
          <option value="">All</option>
          {Object.entries(FINDING_TYPE_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select>
      </div>
      <div className="form-field">
        <label htmlFor="f-category">Category</label>
        <select id="f-category" value={params.get('category') || ''} onChange={(e) => setParam('category', e.target.value)}>
          <option value="">Drift and posture</option>
          <option value="drift">Drift (comparison)</option>
          <option value="posture">Posture (single snapshot)</option>
        </select>
      </div>
      <div className="form-field">
        <label htmlFor="f-role">Role name</label>
        <input id="f-role" type="search" value={role} maxLength={64} placeholder="Contains…" onChange={(e) => setRole(e.target.value)} />
      </div>
      <div className="form-field">
        <label htmlFor="f-from">Detected from</label>
        <input id="f-from" type="date" value={from} onChange={(e) => setParam('from', e.target.value)} aria-invalid={Boolean(dateError)} />
      </div>
      <div className="form-field">
        <label htmlFor="f-to">Detected to</label>
        <input id="f-to" type="date" value={to} onChange={(e) => setParam('to', e.target.value)} aria-invalid={Boolean(dateError)} />
      </div>
      <div className="form-field">
        <label htmlFor="f-scope">Scope</label>
        <select id="f-scope" value={params.get('scope') || 'latest'} onChange={(e) => setParam('scope', e.target.value)} disabled={Boolean(params.get('reportId'))}>
          <option value="latest">Latest snapshot</option>
          <option value="all">All reports (history)</option>
        </select>
      </div>
      <div className="form-actions">
        <button type="button" className="btn btn-ghost" onClick={() => { setRole(''); onReset(); }}>Reset</button>
      </div>
      {dateError && <p className="field-error" role="alert">{dateError}</p>}
    </form>
  );
}

function FindingList() {
  const [params, setParams] = useSearchParams();
  const page = Number(params.get('page') || 1);
  const query = Object.fromEntries(FILTER_KEYS.map((k) => [k, params.get(k) || undefined]));
  const invalidDates = query.from && query.to && query.from > query.to;
  if (query.to) query.to = `${query.to}T23:59:59Z`;
  if (query.from) query.from = `${query.from}T00:00:00Z`;
  const key = params.toString();

  const { data, error, loading, reload } = useAsync(
    (opts) => (invalidDates ? Promise.resolve(null) : listFindings({ ...query, page, pageSize: 20 }, opts)),
    [key],
  );

  const setParam = (name, value) => {
    const next = new URLSearchParams(params);
    if (value) next.set(name, value);
    else next.delete(name);
    next.delete('page');
    setParams(next, { replace: true });
  };

  return (
    <div className="page">
      <DemoBanner show={data?.isDemoData} />
      <FindingFilters params={params} setParam={setParam} onReset={() => setParams(new URLSearchParams(), { replace: true })} />
      {params.get('reportId') && (
        <p className="notice">
          Showing findings from report <span className="mono">{params.get('reportId')}</span>.{' '}
          <button type="button" className="btn-link" onClick={() => setParam('reportId', '')}>Clear</button>
        </p>
      )}
      {error && <ErrorMessage error={error} title="Could not load findings" onRetry={reload} />}
      {loading && !data && <LoadingSpinner label="Loading findings…" />}
      {data && (
        <section className="panel">
          <div className="panel-header">
            <h2>{data.total} finding(s)</h2>
            <span className="muted small">
              Source: {data.source} · {data.scope === 'latest' ? 'latest snapshot' : data.scope === 'report' ? 'single report' : 'all reports'}
            </span>
          </div>
          <FindingsTable
            findings={data.items}
            emptyTitle="No findings match"
            emptyMessage={data.reports.length ? 'Adjust the filters to see more findings.' : 'No reports exist yet for this data source. Collect or compare snapshots first.'}
          />
          <Pagination
            page={data.page}
            totalPages={data.totalPages}
            total={data.total}
            label="findings"
            onPageChange={(p) => {
              const next = new URLSearchParams(params);
              next.set('page', String(p));
              setParams(next);
            }}
          />
        </section>
      )}
    </div>
  );
}

function FactorTable({ risk }) {
  return (
    <table className="data-table compact">
      <thead>
        <tr><th scope="col">Factor</th><th scope="col" className="num">Points</th><th scope="col">Why it applies</th></tr>
      </thead>
      <tbody>
        {risk.factors.map((f) => (
          <tr key={f.id}>
            <td>{f.label}</td>
            <td className="num">+{f.points}</td>
            <td className="small">{f.detail}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function FindingDetails({ findingId }) {
  const { data, error, loading, reload } = useAsync((opts) => getFinding(findingId, opts), [findingId]);
  if (loading && !data) return <LoadingSpinner label="Loading finding…" />;
  if (error) {
    return (
      <div className="page">
        <Link to="/findings" className="link back-link">← All findings</Link>
        <ErrorMessage error={error} title="Could not load the finding" onRetry={reload} />
      </div>
    );
  }
  const { finding: f, report } = data;
  const ex = f.explanation;

  return (
    <div className="page">
      <DemoBanner show={data.isDemoData} message="This finding was produced from synthetic demo snapshots." />
      <Link to="/findings" className="link back-link">← All findings</Link>

      <section className="panel detail-header">
        <div>
          <p className="eyebrow">{typeLabel(f.finding_type)} · {f.category === 'drift' ? 'Drift between snapshots' : 'Posture of one snapshot'}</p>
          <h2 className="detail-title">{ex.title}</h2>
          <p>{ex.description}</p>
          <p className="muted small">
            Role <Link className="link mono" to={`/roles/${encodeURIComponent(f.role_name)}`}>{f.role_name}</Link> · detected {formatDateTime(f.detected_at)}
          </p>
        </div>
        <div className="detail-badges">
          <RiskBadge severity={f.severity} score={f.risk_score} />
          <SourceBadge source={f.source} />
          <span className="tag">{CLASSIFICATION_LABELS[f.classification]}</span>
          <span className={`tag ${f.analysis_method === 'heuristic' ? 'tag-warning' : ''}`}>{f.analysis_method}</span>
          <span className="tag">confidence: {f.risk.confidence}</span>
          {f.uncertain && <span className="tag tag-uncertain">uncertain</span>}
        </div>
      </section>

      <div className="detail-grid">
        <section className="panel">
          <h3>What changed</h3>
          <p>{ex.what_changed}</p>
          <h3>Why it may matter</h3>
          <p>{ex.why_it_matters}</p>
          <h3>Potential impact</h3>
          <p>{ex.potential_impact}</p>
        </section>
        <section className="panel">
          <h3>Recommended remediation</h3>
          <p className="remediation">{ex.remediation}</p>
          <h3>Investigation steps</h3>
          <ol className="steps">
            {ex.investigation_steps.map((s) => <li key={s}>{s}</li>)}
          </ol>
        </section>
      </div>

      <section className="panel">
        <h3>Before and after</h3>
        <div className="diff-grid">
          <JsonViewer data={f.previous_state} title={f.baseline_snapshot_id ? `Previous state (${f.baseline_snapshot_id})` : 'Previous state (not applicable)'} />
          <JsonViewer data={f.current_state} title={`Current state (${f.current_snapshot_id})`} />
        </div>
      </section>

      <div className="detail-grid">
        <section className="panel">
          <h3>Evidence</h3>
          <ul className="evidence-list">
            {ex.evidence_summary.map((line, i) => <li key={i}>{line}</li>)}
          </ul>
          <JsonViewer data={f.evidence} title="Raw evidence" defaultOpen={false} />
        </section>
        <section className="panel">
          <h3>Risk score {f.risk_score}/100</h3>
          <FactorTable risk={f.risk} />
          <p className="small">{f.risk.reasoning}</p>
          <p className="muted small">
            Thresholds: critical ≥ {f.risk.thresholds.critical}, high ≥ {f.risk.thresholds.high}, medium ≥ {f.risk.thresholds.medium}. Confidence multiplier {f.risk.confidence_multiplier}.
          </p>
        </section>
      </div>

      <section className="panel limitations">
        <h3>Confidence and limitations</h3>
        <p>{ex.confidence_limitations}</p>
        <p className="muted small">
          Report <span className="mono">{report.report_id}</span> ({report.report_type}) · finding <span className="mono">{f.finding_id}</span>
        </p>
      </section>
    </div>
  );
}

export default function DriftFindings() {
  const { findingId } = useParams();
  return findingId ? <FindingDetails findingId={findingId} /> : <FindingList />;
}
