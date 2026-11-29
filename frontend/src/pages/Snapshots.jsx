import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import LoadingSpinner from '../components/LoadingSpinner.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import EmptyState from '../components/EmptyState.jsx';
import ConfirmationModal from '../components/ConfirmationModal.jsx';
import JsonViewer from '../components/JsonViewer.jsx';
import DemoBanner from '../components/DemoBanner.jsx';
import FindingsTable from '../components/FindingsTable.jsx';
import { SourceBadge } from '../components/RiskBadge.jsx';
import { useAsync } from '../hooks/useAsync.js';
import { useAppStatus } from '../context/AppStatusContext.jsx';
import { createSnapshot, getSnapshot, getSnapshotFindings, listSnapshots, seedDemoData } from '../services/snapshotService.js';
import { compareSnapshots } from '../services/driftService.js';
import { formatDateTime } from '../utils/format.js';

const LABEL_PATTERN = /^[A-Za-z0-9 ._:/()-]{1,80}$/;

function validateComparison(baseline, current) {
  if (!baseline || !current) return 'Select a baseline and a current snapshot.';
  if (baseline.snapshot_id === current.snapshot_id) return 'Baseline and current must be different snapshots.';
  if (baseline.source !== current.source) return 'Demo and live snapshots cannot be compared.';
  if (baseline.account_id && current.account_id && baseline.account_id !== current.account_id) return 'The snapshots belong to different AWS accounts.';
  if (baseline.created_at > current.created_at) return 'The baseline must be older than the current snapshot.';
  return null;
}

function SnapshotInspector({ snapshotId, onClose }) {
  const detail = useAsync((opts) => getSnapshot(snapshotId, opts), [snapshotId]);
  const findings = useAsync((opts) => getSnapshotFindings(snapshotId, opts), [snapshotId]);
  return (
    <section className="panel inspector" aria-label={`Snapshot ${snapshotId}`}>
      <div className="panel-header">
        <h2 className="mono">{snapshotId}</h2>
        <button type="button" className="btn btn-ghost btn-sm" onClick={onClose}>Close</button>
      </div>
      {detail.loading && !detail.data && <LoadingSpinner inline label="Loading snapshot…" />}
      <ErrorMessage error={detail.error} title="Could not load the snapshot" onRetry={detail.reload} />
      {detail.data && (() => {
        const s = detail.data.snapshot;
        return (
          <>
            <DemoBanner show={detail.data.isDemoData} message="This snapshot contains synthetic demo data." />
            <dl className="kv-list two-col">
              <dt>Created</dt><dd>{formatDateTime(s.created_at)}</dd>
              <dt>Account</dt><dd className="mono">{s.account_id || 'Unknown'}</dd>
              <dt>Status</dt><dd><span className={`tag tag-status-${s.status}`}>{s.status}</span></dd>
              <dt>Roles</dt><dd>{s.role_count}</dd>
              <dt>Label</dt><dd>{s.label || '—'}</dd>
              <dt>Config hash</dt><dd className="mono break small">{s.config_hash}</dd>
              <dt>Collector</dt><dd>{s.collector.name} {s.collector.version}</dd>
              <dt>Scope</dt><dd>{s.collection_scope} ({s.aws_region || 'no region'})</dd>
            </dl>
            {s.collection_errors.length > 0 && (
              <div className="error-box warning" role="note">
                <div className="error-title">Collection errors ({s.collection_errors.length})</div>
                <p className="small">This snapshot is partial. Missing data is not evidence that no risky configuration exists.</p>
                <ul className="error-details">
                  {s.collection_errors.map((e, i) => (
                    <li key={i}>
                      {e.role_name ? `${e.role_name}: ` : ''}{e.operation} → {e.error_code}
                      {e.missing_permission ? ` (missing ${e.missing_permission})` : ''}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <h3>Roles</h3>
            <p className="role-chips">
              {s.roles.map((r) => <span key={r.arn} className="tag mono">{r.role_name}</span>)}
            </p>
            <JsonViewer data={s} title="Full snapshot JSON" defaultOpen={false} maxHeight={360} />
          </>
        );
      })()}
      <h3>Associated findings</h3>
      <p className="muted small">Posture analysis of this snapshot plus comparisons where it is the current snapshot.</p>
      {findings.loading && !findings.data && <LoadingSpinner inline label="Loading findings…" />}
      <ErrorMessage error={findings.error} title="Could not load findings" onRetry={findings.reload} />
      {findings.data && <FindingsTable findings={findings.data.items.slice(0, 10)} compact emptyMessage="No reports reference this snapshot yet." />}
    </section>
  );
}

export default function Snapshots() {
  const navigate = useNavigate();
  const { mode } = useAppStatus();
  const [sourceFilter, setSourceFilter] = useState('');
  const { data, error, loading, reload } = useAsync((opts) => listSnapshots(sourceFilter || undefined, opts), [sourceFilter]);
  const [baselineId, setBaselineId] = useState('');
  const [currentId, setCurrentId] = useState('');
  const [inspectId, setInspectId] = useState(null);
  const [form, setForm] = useState({ mode: '', label: '' });
  const [formError, setFormError] = useState(null);
  const [pending, setPending] = useState(null); // 'create' | 'compare' | 'seed'
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState(null);
  const [result, setResult] = useState(null);

  const items = data?.items || [];
  const baseline = items.find((s) => s.snapshot_id === baselineId);
  const current = items.find((s) => s.snapshot_id === currentId);
  const comparisonError = validateComparison(baseline, current);
  const createMode = form.mode || mode || 'demo';

  function requestCreate(event) {
    event.preventDefault();
    const label = form.label.trim();
    if (label && !LABEL_PATTERN.test(label)) {
      setFormError('Labels may contain letters, digits, spaces and . _ : / ( ) - (up to 80 characters).');
      return;
    }
    setFormError(null);
    setPending('create');
  }

  async function confirmAction() {
    setBusy(true);
    setActionError(null);
    try {
      if (pending === 'create') {
        const res = await createSnapshot({ mode: createMode, label: form.label.trim() || undefined });
        setResult({ kind: 'create', ...res });
        setForm({ mode: form.mode, label: '' });
      } else if (pending === 'compare') {
        const res = await compareSnapshots(baselineId, currentId);
        setResult({ kind: 'compare', ...res });
      } else if (pending === 'seed') {
        const res = await seedDemoData(true);
        setResult({ kind: 'seed', message: res.message });
      }
      setPending(null);
      reload();
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  }

  const modal = {
    create: {
      title: createMode === 'live' ? 'Collect live IAM configuration?' : 'Create a demo snapshot?',
      message:
        createMode === 'live'
          ? 'The engine will call read-only IAM APIs using your configured AWS credentials (credential provider chain) and save a new snapshot. No AWS resources are changed.'
          : 'A synthetic snapshot will be generated from the demo data set.',
      confirm: 'Create snapshot',
    },
    compare: {
      title: 'Run drift comparison?',
      message: `Compare baseline ${baselineId} with current ${currentId}. The findings report will be saved locally.`,
      confirm: 'Compare',
    },
    seed: {
      title: 'Add a new demo data set?',
      message: 'Two more synthetic snapshots and their reports will be generated. Existing files are kept.',
      confirm: 'Generate',
    },
  }[pending] || {};

  return (
    <div className="page">
      <DemoBanner show={mode === 'demo'} message="The application is in demo mode. Demo snapshots are synthetic and labelled DEMO." />

      <div className="dashboard-grid">
        <section className="panel">
          <div className="panel-header"><h2>Create snapshot</h2></div>
          <form className="form-grid" onSubmit={requestCreate} noValidate>
            <div className="form-field">
              <label htmlFor="snap-mode">Collection mode</label>
              <select id="snap-mode" value={form.mode || mode || 'demo'} onChange={(e) => setForm({ ...form, mode: e.target.value })}>
                <option value="demo">Demo (synthetic data)</option>
                <option value="live">Live (AWS, read-only)</option>
              </select>
            </div>
            <div className="form-field">
              <label htmlFor="snap-label">Label (optional)</label>
              <input
                id="snap-label"
                type="text"
                maxLength={80}
                value={form.label}
                placeholder="e.g. Before release 2.4"
                aria-invalid={Boolean(formError)}
                aria-describedby={formError ? 'snap-label-error' : undefined}
                onChange={(e) => setForm({ ...form, label: e.target.value })}
              />
              {formError && <p id="snap-label-error" className="field-error">{formError}</p>}
            </div>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary">Create snapshot</button>
              {mode === 'demo' && (
                <button type="button" className="btn btn-ghost" onClick={() => setPending('seed')}>Add demo data set</button>
              )}
            </div>
          </form>
        </section>

        <section className="panel">
          <div className="panel-header"><h2>Compare snapshots</h2></div>
          <dl className="kv-list">
            <dt>Baseline</dt><dd className="mono">{baselineId || 'Select in the table'}</dd>
            <dt>Current</dt><dd className="mono">{currentId || 'Select in the table'}</dd>
          </dl>
          {comparisonError && (baselineId || currentId) && <p className="field-error">{comparisonError}</p>}
          <button type="button" className="btn btn-primary" disabled={Boolean(comparisonError)} onClick={() => setPending('compare')}>
            Compare
          </button>
        </section>
      </div>

      {result && (
        <div className="notice success" role="status">
          {result.kind === 'create' && (
            <>
              Snapshot <span className="mono">{result.snapshot.snapshot_id}</span> created ({result.snapshot.role_count} roles, {result.snapshot.status}).{' '}
              {result.comparisonReport
                ? <Link className="link" to={`/findings?reportId=${result.comparisonReport.report_id}&scope=all`}>Compared with the previous snapshot: {result.comparisonReport.summary.total} findings.</Link>
                : 'No earlier snapshot with the same source and account to compare against.'}
            </>
          )}
          {result.kind === 'compare' && (
            <>
              Comparison complete: {result.report.summary.total} findings across {result.report.summary.roles_affected} role(s).{' '}
              <button type="button" className="btn-link" onClick={() => navigate(`/findings?reportId=${result.report.report_id}&scope=all`)}>
                View findings
              </button>
            </>
          )}
          {result.kind === 'seed' && result.message}
        </div>
      )}

      <section className="panel">
        <div className="panel-header">
          <h2>Snapshots</h2>
          <div className="form-field inline">
            <label htmlFor="snap-source">Source</label>
            <select id="snap-source" value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
              <option value="">All</option>
              <option value="demo">Demo</option>
              <option value="live">Live</option>
            </select>
          </div>
        </div>
        {error && <ErrorMessage error={error} title="Could not load snapshots" onRetry={reload} />}
        {loading && !data && <LoadingSpinner label="Loading snapshots…" />}
        {data?.invalid?.length > 0 && (
          <div className="error-box warning" role="note">
            <div className="error-title">{data.invalid.length} snapshot file(s) failed validation and are hidden</div>
            <ul className="error-details">
              {data.invalid.map((i) => <li key={i.snapshot_id}><span className="mono">{i.snapshot_id}</span>: {i.error}</li>)}
            </ul>
          </div>
        )}
        {data && items.length === 0 && (
          <EmptyState title="No snapshots" message="Create a snapshot or generate demo data to get started." compact />
        )}
        {items.length > 0 && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Baseline</th>
                  <th scope="col">Current</th>
                  <th scope="col">Snapshot ID</th>
                  <th scope="col">Account</th>
                  <th scope="col">Created</th>
                  <th scope="col" className="num">Roles</th>
                  <th scope="col">Status</th>
                  <th scope="col"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.snapshot_id} className={inspectId === s.snapshot_id ? 'selected' : ''}>
                    <td>
                      <input type="radio" name="baseline" aria-label={`Use ${s.snapshot_id} as baseline`} checked={baselineId === s.snapshot_id} onChange={() => setBaselineId(s.snapshot_id)} />
                    </td>
                    <td>
                      <input type="radio" name="current" aria-label={`Use ${s.snapshot_id} as current`} checked={currentId === s.snapshot_id} onChange={() => setCurrentId(s.snapshot_id)} />
                    </td>
                    <td>
                      <div className="cell-title mono">{s.snapshot_id} <SourceBadge source={s.source} /></div>
                      {s.label && <div className="cell-sub">{s.label}</div>}
                    </td>
                    <td className="mono">{s.account_id || 'Unknown'}</td>
                    <td className="nowrap">{formatDateTime(s.created_at)}</td>
                    <td className="num">{s.role_count}</td>
                    <td>
                      <span className={`tag tag-status-${s.status}`}>{s.status}</span>
                      {s.collection_error_count > 0 && <div className="cell-sub">{s.collection_error_count} error(s)</div>}
                    </td>
                    <td>
                      <button type="button" className="btn btn-secondary btn-sm" onClick={() => setInspectId(s.snapshot_id)}>Inspect</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {inspectId && <SnapshotInspector snapshotId={inspectId} onClose={() => setInspectId(null)} />}

      <ConfirmationModal
        open={Boolean(pending)}
        title={modal.title}
        message={modal.message}
        confirmLabel={modal.confirm}
        busy={busy}
        onConfirm={confirmAction}
        onCancel={() => { setPending(null); setActionError(null); }}
      >
        <ErrorMessage error={actionError} title="The operation failed" />
      </ConfirmationModal>
    </div>
  );
}
