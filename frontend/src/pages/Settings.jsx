import { useEffect, useState } from 'react';
import LoadingSpinner from '../components/LoadingSpinner.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import ConfirmationModal from '../components/ConfirmationModal.jsx';
import { useAsync } from '../hooks/useAsync.js';
import { useAppStatus } from '../context/AppStatusContext.jsx';
import { getSettings, testAwsConnection, updateSettings } from '../services/settingsService.js';
import { API_BASE_URL } from '../services/api.js';
import { formatDateTime } from '../utils/format.js';

function StatusRow({ label, status, detail }) {
  const tone = { ok: 'ok', connected: 'ok', online: 'ok', degraded: 'warning', partial: 'warning', checking: 'neutral' }[status] || 'error';
  return (
    <li className="status-row">
      <span className={`status-indicator status-${tone === 'ok' ? 'online' : tone === 'warning' ? 'degraded' : tone === 'neutral' ? 'checking' : 'offline'}`}>
        <span className="status-dot" aria-hidden="true" />
        {label}
      </span>
      <span className="status-detail">{detail}</span>
    </li>
  );
}

function validateThresholds(t) {
  const values = [t.critical, t.high, t.medium].map(Number);
  if (values.some((v) => !Number.isInteger(v) || v < 1 || v > 100)) return 'Thresholds must be whole numbers between 1 and 100.';
  if (!(values[2] < values[1] && values[1] < values[0])) return 'Thresholds must satisfy medium < high < critical.';
  return null;
}

export default function Settings() {
  const appStatus = useAppStatus();
  const { data, error, loading, reload } = useAsync((opts) => getSettings(opts), []);
  const [thresholds, setThresholds] = useState({ critical: '', high: '', medium: '' });
  const [thresholdError, setThresholdError] = useState(null);
  const [pendingMode, setPendingMode] = useState(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState(null);
  const [saved, setSaved] = useState(null);
  const [awsTest, setAwsTest] = useState({ running: false, result: null, error: null });

  useEffect(() => {
    if (data) setThresholds({ ...data.riskThresholds });
  }, [data]);

  if (loading && !data) return <LoadingSpinner label="Loading settings…" />;
  if (error && !data) return <ErrorMessage error={error} title="Could not load settings" onRetry={reload} />;

  const health = appStatus.health;
  const engine = health?.dependencies?.pythonEngine;

  async function save(changes, message) {
    setSaving(true);
    setSaveError(null);
    try {
      await updateSettings(changes);
      setSaved(message);
      reload();
      appStatus.refresh(true);
      return true;
    } catch (err) {
      setSaveError(err);
      return false;
    } finally {
      setSaving(false);
    }
  }

  async function submitThresholds(event) {
    event.preventDefault();
    const problem = validateThresholds(thresholds);
    setThresholdError(problem);
    if (problem) return;
    await save(
      { riskThresholds: { critical: Number(thresholds.critical), high: Number(thresholds.high), medium: Number(thresholds.medium) } },
      'Thresholds saved. They apply to comparisons and analyses run from now on.',
    );
  }

  async function confirmMode() {
    const ok = await save({ mode: pendingMode }, `Operating mode changed to ${pendingMode}.`);
    if (ok) setPendingMode(null);
  }

  async function runAwsTest() {
    setAwsTest({ running: true, result: null, error: null });
    try {
      setAwsTest({ running: false, result: await testAwsConnection(), error: null });
    } catch (err) {
      setAwsTest({ running: false, result: null, error: err });
    }
  }

  return (
    <div className="page">
      <div className="dashboard-grid">
        <section className="panel">
          <div className="panel-header">
            <h2>System status</h2>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => appStatus.refresh(true)}>Refresh</button>
          </div>
          <ul className="status-list">
            <StatusRow
              label="Backend API"
              status={appStatus.error ? 'offline' : health ? 'online' : 'checking'}
              detail={appStatus.error ? appStatus.error.message : `${API_BASE_URL}${health ? ` · up ${Math.round(health.uptimeSeconds / 60)} min` : ''}`}
            />
            <StatusRow
              label="Python engine"
              status={engine?.status || (health ? 'unavailable' : 'checking')}
              detail={engine?.status === 'ok' ? `Python ${engine.pythonVersion} · engine ${engine.engineVersion}` : engine?.error?.message || 'Waiting for health check'}
            />
            <StatusRow
              label="Data directory"
              status={health?.dependencies?.dataDirectory?.status || 'checking'}
              detail={health?.dependencies?.dataDirectory?.writable ? 'Writable' : 'Not writable or not checked yet'}
            />
            <StatusRow
              label="AWS connectivity"
              status={awsTest.result?.status || (awsTest.error ? 'failed' : 'checking')}
              detail={awsTest.result ? awsTest.result.message : awsTest.error ? awsTest.error.message : 'Not tested in this session'}
            />
          </ul>
          {appStatus.checkedAt && <p className="muted small">Last checked {formatDateTime(appStatus.checkedAt)}</p>}
        </section>

        <section className="panel">
          <div className="panel-header"><h2>AWS connection test</h2></div>
          <p className="small">
            Runs <code>sts:GetCallerIdentity</code> and read-only IAM calls with the credentials the backend host already has (AWS
            profile, environment or IAM role). Credentials are never entered or shown here.
          </p>
          <button type="button" className="btn btn-primary" onClick={runAwsTest} disabled={awsTest.running}>
            {awsTest.running ? 'Testing…' : 'Test AWS connection'}
          </button>
          <ErrorMessage error={awsTest.error} title="Connection test failed" />
          {awsTest.result && (
            <div className="aws-result">
              <dl className="kv-list">
                <dt>Status</dt><dd>{awsTest.result.status}</dd>
                <dt>Account</dt><dd className="mono">{awsTest.result.accountId || '—'}</dd>
                <dt>Identity</dt><dd className="mono break">{awsTest.result.callerArn || '—'}</dd>
                <dt>Credential source</dt><dd>{awsTest.result.credentialSource || '—'}</dd>
              </dl>
              <table className="data-table compact">
                <thead><tr><th scope="col">Permission</th><th scope="col">Result</th><th scope="col">Detail</th></tr></thead>
                <tbody>
                  {awsTest.result.checks.map((c) => (
                    <tr key={c.permission}>
                      <td className="mono">{c.permission}</td>
                      <td><span className={`tag ${c.status === 'ok' ? 'tag-ok' : 'tag-danger'}`}>{c.status}</span></td>
                      <td className="small">{c.error_code ? `${c.error_code}: ${c.message}` : c.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel">
          <div className="panel-header"><h2>Operating mode</h2></div>
          <p className="small">
            Demo mode uses clearly labelled synthetic data. Live mode collects from AWS. Data from the two sources is stored
            separately by its <code>source</code> field and is never compared or mixed.
          </p>
          <fieldset className="radio-group">
            <legend className="sr-only">Operating mode</legend>
            {['demo', 'live'].map((m) => (
              <label key={m} className={`radio-card${data.mode === m ? ' checked' : ''}`}>
                <input type="radio" name="mode" value={m} checked={data.mode === m} onChange={() => setPendingMode(m)} />
                <span className="radio-title">{m === 'demo' ? 'Demo' : 'Live AWS'}</span>
                <span className="radio-text">{m === 'demo' ? 'Synthetic roles and findings, no AWS access needed.' : 'Read-only collection with the Boto3 credential chain.'}</span>
              </label>
            ))}
          </fieldset>
        </section>

        <section className="panel">
          <div className="panel-header"><h2>Risk thresholds</h2></div>
          <form className="form-grid three" onSubmit={submitThresholds} noValidate>
            {['critical', 'high', 'medium'].map((key) => (
              <div className="form-field" key={key}>
                <label htmlFor={`t-${key}`}>{key[0].toUpperCase() + key.slice(1)} ≥</label>
                <input
                  id={`t-${key}`}
                  type="number"
                  min={1}
                  max={100}
                  step={1}
                  value={thresholds[key]}
                  aria-invalid={Boolean(thresholdError)}
                  onChange={(e) => setThresholds({ ...thresholds, [key]: e.target.value })}
                />
              </div>
            ))}
            {thresholdError && <p className="field-error span-all" role="alert">{thresholdError}</p>}
            <div className="form-actions span-all">
              <button type="submit" className="btn btn-primary" disabled={saving}>Save thresholds</button>
            </div>
          </form>
          <p className="muted small">These bands are a configurable policy for this tool, not an industry standard.</p>
        </section>
      </div>

      {saved && <p className="notice success" role="status">{saved}</p>}
      <ErrorMessage error={saveError} title="Could not save settings" />

      <section className="panel">
        <div className="panel-header"><h2>Configuration (read-only)</h2></div>
        <dl className="kv-list two-col">
          <dt>AWS profile</dt><dd className="mono">{data.aws.profile || '(default credential chain)'}</dd>
          <dt>AWS region</dt><dd className="mono">{data.aws.region}</dd>
          <dt>Credential provider</dt><dd>{data.aws.credentialProvider}</dd>
          <dt>Python executable</dt><dd className="mono">{data.engine.pythonExecutable}</dd>
          <dt>Engine timeout</dt><dd>{data.engine.timeoutSeconds} s</dd>
          <dt>Snapshot storage</dt><dd className="mono">{data.storage.snapshotsDirectory}</dd>
          <dt>Report storage</dt><dd className="mono">{data.storage.reportsDirectory}</dd>
          <dt>Allowed origins</dt><dd className="mono">{data.frontendOrigins.join(', ')}</dd>
          <dt>Schema version</dt><dd>{data.schemaVersion}</dd>
          <dt>Settings source</dt><dd>{data.settingsSource}{data.updatedAt ? ` (updated ${formatDateTime(data.updatedAt)})` : ''}</dd>
        </dl>
        <p className="muted small">AWS profile, region and paths are set through environment variables on the backend host (see README).</p>
      </section>

      <ConfirmationModal
        open={Boolean(pendingMode)}
        title={`Switch to ${pendingMode} mode?`}
        message={
          pendingMode === 'live'
            ? 'The dashboard will show live snapshots only. Collections will call read-only AWS IAM APIs with the credentials available to the backend.'
            : 'The dashboard will show synthetic demo data only. Live snapshots are kept on disk.'
        }
        confirmLabel="Switch mode"
        busy={saving}
        onConfirm={confirmMode}
        onCancel={() => setPendingMode(null)}
      >
        <ErrorMessage error={saveError} title="Could not change mode" />
      </ConfirmationModal>
    </div>
  );
}
