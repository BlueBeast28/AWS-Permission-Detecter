import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import LoadingSpinner from '../components/LoadingSpinner.jsx';
import ErrorMessage from '../components/ErrorMessage.jsx';
import EmptyState from '../components/EmptyState.jsx';
import RiskBadge, { SourceBadge } from '../components/RiskBadge.jsx';
import FindingsTable from '../components/FindingsTable.jsx';
import JsonViewer from '../components/JsonViewer.jsx';
import DemoBanner from '../components/DemoBanner.jsx';
import Pagination from '../components/Pagination.jsx';
import { useAsync, useDebouncedValue } from '../hooks/useAsync.js';
import { getRole, listRoles } from '../services/iamService.js';
import { formatDate, formatDateTime, lastUsedText } from '../utils/format.js';

const COLUMNS = [
  { key: 'roleName', label: 'Role' },
  { key: 'createDate', label: 'Created' },
  { key: 'policyCount', label: 'Policies' },
  { key: null, label: 'Trust' },
  { key: 'lastUsed', label: 'Last used' },
  { key: 'riskScore', label: 'Risk' },
];

function TrustSummary({ trust }) {
  if (trust.status !== 'ok') return <span className="tag tag-warning">Trust policy {trust.status}</span>;
  const types = [...new Set(trust.principals.map((p) => p.type))];
  return (
    <span className="trust-summary">
      {types.map((t) => (
        <span key={t} className="tag">{t}</span>
      ))}
      {trust.hasWildcard && <span className="tag tag-danger" title="Wildcard principal">*</span>}
      {!trust.hasWildcard && trust.hasCrossAccount && <span className="tag tag-warning" title="Trusts another AWS account">cross-account</span>}
    </span>
  );
}

function RoleList() {
  const navigate = useNavigate();
  const [search, setSearch] = useState('');
  const [sort, setSort] = useState({ key: 'riskScore', order: 'desc' });
  const [page, setPage] = useState(1);
  const debouncedSearch = useDebouncedValue(search.trim());
  const { data, error, loading, reload } = useAsync(
    (opts) => listRoles({ search: debouncedSearch, sort: sort.key, order: sort.order, page, pageSize: 15 }, opts),
    [debouncedSearch, sort.key, sort.order, page],
  );

  const toggleSort = (key) => {
    if (!key) return;
    setPage(1);
    setSort((prev) => ({ key, order: prev.key === key && prev.order === 'asc' ? 'desc' : 'asc' }));
  };

  return (
    <div className="page">
      <DemoBanner show={data?.isDemoData} />
      <div className="page-toolbar">
        <div className="form-field inline grow">
          <label htmlFor="role-search">Search roles</label>
          <input
            id="role-search"
            type="search"
            placeholder="Role name, ARN or policy name"
            value={search}
            maxLength={128}
            onChange={(e) => { setSearch(e.target.value); setPage(1); }}
          />
        </div>
        {data?.snapshot && (
          <p className="muted small">
            Snapshot <span className="mono">{data.snapshot.snapshot_id}</span> · account {data.snapshot.account_id || 'unknown'} ·{' '}
            {formatDateTime(data.snapshot.created_at)}
          </p>
        )}
      </div>

      {error && <ErrorMessage error={error} title="Could not load roles" onRetry={reload} />}
      {loading && !data && <LoadingSpinner label="Loading roles…" />}
      {data && !data.snapshot && (
        <EmptyState
          title="No inventory available"
          message="Collect a snapshot to see IAM roles."
          action={<Link className="btn btn-primary" to="/snapshots">Go to snapshots</Link>}
        />
      )}
      {data?.snapshot && (
        <section className="panel">
          {data.items.length === 0 ? (
            <EmptyState title="No matching roles" message="Try a different search term." compact />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    {COLUMNS.map((col) => (
                      <th
                        key={col.label}
                        scope="col"
                        aria-sort={sort.key === col.key ? (sort.order === 'asc' ? 'ascending' : 'descending') : undefined}
                      >
                        {col.key ? (
                          <button type="button" className="sort-button" onClick={() => toggleSort(col.key)}>
                            {col.label}
                            <span className="sort-indicator" aria-hidden="true">
                              {sort.key === col.key ? (sort.order === 'asc' ? '▲' : '▼') : '↕'}
                            </span>
                          </button>
                        ) : (
                          col.label
                        )}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((role) => (
                    <tr
                      key={role.arn}
                      className="clickable"
                      tabIndex={0}
                      onClick={() => navigate(`/roles/${encodeURIComponent(role.roleName)}`)}
                      onKeyDown={(e) => e.key === 'Enter' && navigate(`/roles/${encodeURIComponent(role.roleName)}`)}
                    >
                      <td>
                        <div className="cell-title mono">{role.roleName}</div>
                        <div className="cell-sub mono">{role.arn}</div>
                      </td>
                      <td className="nowrap">{formatDate(role.createDate)}</td>
                      <td>
                        <div>{role.attachedPolicies.length} managed · {role.inlinePolicyNames.length} inline</div>
                        <div className="cell-sub">{role.attachedPolicies.map((p) => p.name).join(', ') || 'No managed policies'}</div>
                      </td>
                      <td><TrustSummary trust={role.trust} /></td>
                      <td className="nowrap">{lastUsedText(role.lastUsed)}</td>
                      <td>
                        {role.risk.findingCount ? (
                          <>
                            <RiskBadge severity={role.risk.maxSeverity} score={role.risk.maxScore} />
                            <div className="cell-sub">{role.risk.findingCount} finding(s)</div>
                          </>
                        ) : (
                          <span className="muted">No findings</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <Pagination page={data.page} totalPages={data.totalPages} total={data.total} onPageChange={setPage} label="roles" />
        </section>
      )}
    </div>
  );
}

function PolicyBlock({ title, policy }) {
  return (
    <div className="policy-block">
      <div className="policy-head">
        <strong className="mono">{title}</strong>
        {policy.is_aws_managed !== undefined && (
          <span className="tag">{policy.is_aws_managed ? 'AWS managed' : 'Customer managed'}</span>
        )}
        {policy.default_version_id && <span className="tag">{policy.default_version_id}</span>}
        {policy.document_status !== 'ok' && <span className="tag tag-warning">Document {policy.document_status}</span>}
      </div>
      {policy.policy_arn && <div className="cell-sub mono">{policy.policy_arn}</div>}
      {policy.document ? (
        <JsonViewer data={policy.document} title="Policy document" defaultOpen={false} />
      ) : (
        <p className="muted small">The policy document is not available ({policy.document_status}). Analysis of this policy is incomplete.</p>
      )}
    </div>
  );
}

function RoleDetails({ roleName }) {
  const { data, error, loading, reload } = useAsync((opts) => getRole(roleName, undefined, opts), [roleName]);

  if (loading && !data) return <LoadingSpinner label="Loading role…" />;
  if (error) {
    return (
      <div className="page">
        <Link to="/roles" className="link back-link">← All roles</Link>
        <ErrorMessage error={error} title="Could not load the role" onRetry={reload} />
      </div>
    );
  }
  const { role, summary, findings, collectionErrors, snapshot } = data;

  return (
    <div className="page">
      <DemoBanner show={data.isDemoData} />
      <Link to="/roles" className="link back-link">← All roles</Link>
      <section className="panel detail-header">
        <div>
          <h2 className="detail-title mono">{role.role_name}</h2>
          <p className="mono muted break">{role.arn}</p>
          {role.description && <p>{role.description}</p>}
        </div>
        <div className="detail-badges">
          <SourceBadge source={snapshot.source} />
          {summary.risk.findingCount ? <RiskBadge severity={summary.risk.maxSeverity} score={summary.risk.maxScore} /> : <span className="badge badge-none">No findings</span>}
        </div>
      </section>

      <div className="detail-grid">
        <section className="panel">
          <h3>Role facts</h3>
          <dl className="kv-list">
            <dt>Created</dt><dd>{formatDateTime(role.create_date)}</dd>
            <dt>Path</dt><dd className="mono">{role.path}</dd>
            <dt>Last used</dt><dd>{lastUsedText(role.last_used)}</dd>
            <dt>Max session</dt><dd>{role.max_session_duration ? `${role.max_session_duration / 3600} h` : 'Not available'}</dd>
            <dt>Boundary</dt><dd className="mono">{role.permissions_boundary ? role.permissions_boundary.policy_arn : 'None'}</dd>
            <dt>Account</dt><dd className="mono">{snapshot.account_id || 'Unknown'}</dd>
            <dt>Snapshot</dt><dd className="mono">{snapshot.snapshot_id}</dd>
            <dt>Tags</dt><dd>{role.tags.length ? role.tags.map((t) => `${t.key}=${t.value}`).join(', ') : 'None'}</dd>
          </dl>
        </section>

        <section className="panel">
          <h3>Who can assume this role</h3>
          {summary.trust.status !== 'ok' ? (
            <p className="muted">Trust policy is {summary.trust.status}; trust analysis is incomplete.</p>
          ) : (
            <table className="data-table compact">
              <thead>
                <tr><th scope="col">Type</th><th scope="col">Principal</th><th scope="col">Conditions</th></tr>
              </thead>
              <tbody>
                {summary.trust.principals.map((p) => (
                  <tr key={`${p.type}-${p.value}`}>
                    <td>{p.type}</td>
                    <td className="mono break">
                      {p.value}
                      {p.wildcard && <span className="tag tag-danger">wildcard</span>}
                      {p.crossAccount && <span className="tag tag-warning">cross-account</span>}
                    </td>
                    <td className="mono small">{p.conditionKeys.length ? p.conditionKeys.join(', ') : <span className="muted">none</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {role.trust_policy && <JsonViewer data={role.trust_policy} title="Trust policy document" defaultOpen={false} />}
        </section>
      </div>

      {collectionErrors.length > 0 && (
        <div className="error-box warning" role="note">
          <div className="error-title">Collection gaps for this role</div>
          <ul className="error-details">
            {collectionErrors.map((e, i) => (
              <li key={i}>
                {e.operation}: {e.error_code}
                {e.missing_permission ? ` (missing ${e.missing_permission})` : ''}
              </li>
            ))}
          </ul>
        </div>
      )}

      <section className="panel">
        <h3>Findings for this role</h3>
        <FindingsTable findings={findings} emptyMessage="No active findings reference this role." />
      </section>

      <section className="panel">
        <h3>Attached managed policies ({role.attached_managed_policies.length})</h3>
        {role.attached_managed_policies.length === 0 && <p className="muted">None</p>}
        {role.attached_managed_policies.map((p) => (
          <PolicyBlock key={p.policy_arn} title={p.policy_name} policy={p} />
        ))}
        <h3>Inline policies ({role.inline_policies.length})</h3>
        {role.inline_policies.length === 0 && <p className="muted">None</p>}
        {role.inline_policies.map((p) => (
          <PolicyBlock key={p.policy_name} title={p.policy_name} policy={p} />
        ))}
        {role.permissions_boundary && (
          <>
            <h3>Permissions boundary</h3>
            <PolicyBlock title={role.permissions_boundary.policy_name} policy={role.permissions_boundary} />
          </>
        )}
      </section>
    </div>
  );
}

export default function IAMRoles() {
  const { roleName } = useParams();
  return roleName ? <RoleDetails roleName={roleName} /> : <RoleList />;
}
