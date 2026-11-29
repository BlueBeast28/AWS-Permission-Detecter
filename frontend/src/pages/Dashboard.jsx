import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import StatCard from '../components/StatCard.jsx';
import FindingsTable from '../components/FindingsTable.jsx';
import LoadingSpinner from '../components/LoadingSpinner.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import EmptyState from '../components/EmptyState.jsx';
import ConfirmationModal from '../components/ConfirmationModal.jsx';
import DemoBanner from '../components/DemoBanner.jsx';
import BarList from '../components/BarList.jsx';
import { SourceBadge } from '../components/RiskBadge.jsx';
import { useAsync } from '../hooks/useAsync.js';
import { getDashboardSummary } from '../services/dashboardService.js';
import { collectIam } from '../services/iamService.js';
import { compareSnapshots } from '../services/driftService.js';
import { seedDemoData } from '../services/snapshotService.js';
import { SEVERITIES, formatDateTime, relativeTime, shortId } from '../utils/format.js';

export default function Dashboard() {
  const navigate = useNavigate();
  const { data, error, loading, reload } = useAsync((opts) => getDashboardSummary(opts), []);
  const [pending, setPending] = useState(null); // 'collect' | 'compare' | 'seed'
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState(null);
  const [notice, setNotice] = useState(null);

  if (loading && !data) return <LoadingSpinner label="Loading security overview…" />;
  if (error && !data) return <ErrorMessage error={error} title="Could not load the dashboard" onRetry={reload} />;

  const snapshots = data.recentSnapshots;
  const canCompare = snapshots.length >= 2;

  async function runAction() {
    setBusy(true);
    setActionError(null);
    try {
      if (pending === 'collect') {
        const result = await collectIam({ mode: data.source });
        setNotice(`Snapshot ${result.snapshot.snapshot_id} created with ${result.snapshot.role_count} roles.`);
      } else if (pending === 'compare') {
        const result = await compareSnapshots(snapshots[1].snapshot_id, snapshots[0].snapshot_id);
        navigate(`/findings?reportId=${result.report.report_id}&scope=all`);
        return;
      } else if (pending === 'seed') {
        const result = await seedDemoData(false);
        setNotice(result.message);
      }
      setPending(null);
      reload();
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  }

  const modalText = {
    collect: {
      title: data.source === 'demo' ? 'Create a demo snapshot?' : 'Collect live IAM configuration?',
      message:
        data.source === 'demo'
          ? 'A new synthetic snapshot will be generated and compared with the previous demo snapshot.'
          : 'The engine will call read-only IAM APIs with your configured AWS credentials and save a new snapshot. Nothing in AWS is modified.',
      confirm: 'Start collection',
    },
    compare: {
      title: 'Compare the two latest snapshots?',
      message: canCompare
        ? `Baseline ${snapshots[1].snapshot_id} will be compared with ${snapshots[0].snapshot_id}.`
        : '',
      confirm: 'Run comparison',
    },
    seed: {
      title: 'Generate demo data?',
      message: 'Two synthetic snapshots and their findings reports will be written to the local data directory.',
      confirm: 'Generate',
    },
  }[pending] || {};

  const actions = (
    <div className="quick-actions">
      <button type="button" className="btn btn-primary" onClick={() => setPending('collect')}>
        {data.source === 'demo' ? 'Create demo snapshot' : 'Collect IAM snapshot'}
      </button>
      <button type="button" className="btn btn-secondary" onClick={() => setPending('compare')} disabled={!canCompare}>
        Compare latest two
      </button>
      <Link to="/snapshots" className="btn btn-ghost">Choose snapshots…</Link>
    </div>
  );

  const modal = (
    <ConfirmationModal
      open={Boolean(pending)}
      title={modalText.title}
      message={modalText.message}
      confirmLabel={modalText.confirm}
      busy={busy}
      onConfirm={runAction}
      onCancel={() => { setPending(null); setActionError(null); }}
    >
      <ErrorMessage error={actionError} title="The operation failed" />
    </ConfirmationModal>
  );

  if (data.totals.snapshots === 0) {
    return (
      <div className="page">
        <DemoBanner show={data.isDemoData} message={data.demoNotice} />
        <EmptyState
          title="No snapshots yet"
          message={
            data.source === 'demo'
              ? 'Generate the synthetic demo data set to explore drift detection without AWS credentials.'
              : 'Collect your first IAM snapshot. You need AWS credentials with the read-only permissions listed in the README.'
          }
          action={
            data.source === 'demo' ? (
              <button type="button" className="btn btn-primary" onClick={() => setPending('seed')}>Generate demo data</button>
            ) : (
              <button type="button" className="btn btn-primary" onClick={() => setPending('collect')}>Collect IAM snapshot</button>
            )
          }
        />
        {notice && <p className="notice">{notice}</p>}
        {modal}
      </div>
    );
  }

  const t = data.totals;
  const severityItems = SEVERITIES.map((s) => ({ key: s, label: s[0].toUpperCase() + s.slice(1), value: data.bySeverity[s], className: `fill-${s}` }));
  const scan = data.latestScan;

  return (
    <div className="page">
      <DemoBanner show={data.isDemoData} message={data.demoNotice} />
      <div className="page-toolbar">
        <p className="page-intro">
          Overview of the latest {data.source} snapshot, its posture analysis and its comparison with the previous snapshot.
        </p>
        {actions}
      </div>
      {notice && <p className="notice" role="status">{notice}</p>}
      {error && <ErrorMessage error={error} title="Refresh failed" onRetry={reload} />}

      <div className="stat-grid">
        <StatCard label="IAM roles" value={t.roles} hint="In the latest snapshot" />
        <StatCard label="Snapshots" value={t.snapshots} hint={`Source: ${data.source}`} />
        <StatCard label="Active findings" value={t.findings} hint={`${t.driftFindings} drift · ${t.postureFindings} posture`} />
        <StatCard label="Critical" value={t.critical} tone={t.critical ? 'critical' : 'default'} hint="Score ≥ critical threshold" />
        <StatCard label="High risk" value={t.high} tone={t.high ? 'high' : 'default'} hint={`${t.medium} medium · ${t.low} low`} />
        <StatCard
          label="Latest scan"
          value={scan ? relativeTime(scan.createdAt) : 'None'}
          tone={scan?.status === 'partial' ? 'warning' : 'ok'}
          hint={scan ? `${scan.status === 'partial' ? `Partial: ${scan.collectionErrorCount} collection error(s)` : 'Complete'}` : ''}
        />
      </div>

      <div className="dashboard-grid">
        <section className="panel span-2">
          <div className="panel-header">
            <h2>Highest-risk active findings</h2>
            <Link to="/findings" className="link">View all</Link>
          </div>
          <FindingsTable findings={data.recentFindings} compact emptyMessage="No findings for the latest snapshot." />
        </section>

        <section className="panel">
          <div className="panel-header"><h2>Severity distribution</h2></div>
          <BarList items={severityItems} total={t.findings} emptyText="No active findings." />
          {t.uncertain > 0 && <p className="muted small">{t.uncertain} finding(s) include an uncertainty indicator.</p>}
        </section>

        <section className="panel">
          <div className="panel-header"><h2>Latest comparison</h2></div>
          {data.latestComparison ? (
            <dl className="kv-list">
              <dt>Baseline</dt>
              <dd className="mono">{shortId(data.latestComparison.baselineSnapshotId, 14)}</dd>
              <dt>Current</dt>
              <dd className="mono">{shortId(data.latestComparison.currentSnapshotId, 14)}</dd>
              <dt>Generated</dt>
              <dd>{formatDateTime(data.latestComparison.generatedAt)}</dd>
              <dt>Drift findings</dt>
              <dd>{data.latestComparison.summary.total} across {data.latestComparison.summary.roles_affected} role(s)</dd>
              <dt>Highest score</dt>
              <dd>{data.latestComparison.summary.max_score}</dd>
            </dl>
          ) : (
            <p className="muted">The latest snapshot has not been compared yet. Collect another snapshot or compare two on the Snapshots page.</p>
          )}
          {data.latestComparison && (
            <Link className="btn btn-secondary btn-sm" to={`/findings?reportId=${data.latestComparison.reportId}&scope=all`}>
              Open comparison findings
            </Link>
          )}
        </section>

        <section className="panel span-2">
          <div className="panel-header">
            <h2>Recent snapshots</h2>
            <Link to="/snapshots" className="link">Manage</Link>
          </div>
          <ul className="snapshot-list">
            {snapshots.map((s) => (
              <li key={s.snapshot_id}>
                <span className="mono">{s.snapshot_id}</span>
                <SourceBadge source={s.source} />
                <span className={`tag tag-status-${s.status}`}>{s.status}</span>
                <span className="muted">{s.role_count} roles · {formatDateTime(s.created_at)}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
      {modal}
    </div>
  );
}
