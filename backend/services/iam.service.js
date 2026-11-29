import { AppError } from '../utils/AppError.js';
import { summarizeFinding } from './drift.service.js';

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 };

function accountOf(principal) {
  if (/^\d{12}$/.test(principal)) return principal;
  const parts = principal.split(':');
  return parts.length >= 5 && /^\d{12}$/.test(parts[4]) ? parts[4] : null;
}

// Summarizes who can assume a role. Purely descriptive; risk judgments come from the engine.
export function summarizeTrust(role, accountId) {
  if (role.trust_policy_status !== 'ok' || !role.trust_policy) {
    return { status: role.trust_policy_status, principals: [], hasWildcard: false, hasCrossAccount: false };
  }
  const principals = [];
  for (const statement of role.trust_policy.Statement) {
    if (statement.Effect !== 'Allow' || !statement.Principal) continue;
    const conditionKeys = Object.values(statement.Condition || {}).flatMap((block) => Object.keys(block));
    const entries =
      statement.Principal === '*'
        ? [['AWS', '*']]
        : Object.entries(statement.Principal).flatMap(([type, values]) => values.map((v) => [type, v]));
    for (const [type, value] of entries) {
      const account = type === 'AWS' ? accountOf(value) : null;
      principals.push({
        type,
        value,
        wildcard: value === '*',
        crossAccount: Boolean(account && accountId && account !== accountId),
        conditionKeys,
      });
    }
  }
  return {
    status: 'ok',
    principals,
    hasWildcard: principals.some((p) => p.wildcard),
    hasCrossAccount: principals.some((p) => p.crossAccount || p.wildcard),
  };
}

function roleSummary(role, snapshot, findingsByRole) {
  const findings = findingsByRole.get(role.role_name) || [];
  const top = findings.reduce((best, f) => (!best || f.risk_score > best.risk_score ? f : best), null);
  return {
    roleName: role.role_name,
    arn: role.arn,
    path: role.path,
    createDate: role.create_date,
    description: role.description,
    attachedPolicies: role.attached_managed_policies.map((p) => ({
      name: p.policy_name,
      arn: p.policy_arn,
      isAwsManaged: p.is_aws_managed,
      documentStatus: p.document_status,
    })),
    inlinePolicyNames: role.inline_policies.map((p) => p.policy_name),
    policyCount: role.attached_managed_policies.length + role.inline_policies.length,
    permissionsBoundary: role.permissions_boundary ? role.permissions_boundary.policy_name : null,
    trust: summarizeTrust(role, snapshot.account_id),
    lastUsed: role.last_used,
    risk: {
      findingCount: findings.length,
      maxScore: top ? top.risk_score : 0,
      maxSeverity: top ? top.severity : null,
    },
  };
}

const SORTERS = {
  roleName: (a, b) => a.roleName.localeCompare(b.roleName),
  createDate: (a, b) => (a.createDate || '').localeCompare(b.createDate || ''),
  lastUsed: (a, b) => (a.lastUsed.last_used_date || '').localeCompare(b.lastUsed.last_used_date || ''),
  policyCount: (a, b) => a.policyCount - b.policyCount,
  riskScore: (a, b) => a.risk.maxScore - b.risk.maxScore || SEVERITY_RANK[a.risk.maxSeverity] - SEVERITY_RANK[b.risk.maxSeverity],
};

export function createIamService({ storage, engine, settings, drift }) {
  async function resolveSnapshot(snapshotId) {
    if (snapshotId) return storage.getSnapshot(snapshotId);
    const source = settings.getRuntimeSettings().mode;
    const { snapshots } = await storage.listSnapshots();
    const latest = snapshots.find((s) => s.source === source);
    return latest ? storage.getSnapshot(latest.snapshot_id) : null;
  }

  async function findingsByRole(snapshot) {
    const { findings } = await drift.activeFindings(snapshot.source);
    const relevant = findings.filter((f) => f.current_snapshot_id === snapshot.snapshot_id);
    const map = new Map();
    for (const f of relevant) {
      if (!map.has(f.role_name)) map.set(f.role_name, []);
      map.get(f.role_name).push(f);
    }
    return map;
  }

  async function listRoles({ search, sort = 'roleName', order = 'asc', page = 1, pageSize = 20, snapshotId }) {
    const snapshot = await resolveSnapshot(snapshotId);
    const mode = settings.getRuntimeSettings().mode;
    if (!snapshot) {
      return { items: [], total: 0, page, pageSize, totalPages: 1, snapshot: null, source: mode, isDemoData: mode === 'demo' };
    }
    const byRole = await findingsByRole(snapshot);
    let roles = snapshot.roles.map((role) => roleSummary(role, snapshot, byRole));
    if (search) {
      const needle = search.toLowerCase();
      roles = roles.filter(
        (r) =>
          r.roleName.toLowerCase().includes(needle) ||
          r.arn.toLowerCase().includes(needle) ||
          r.attachedPolicies.some((p) => p.name.toLowerCase().includes(needle)),
      );
    }
    const sorter = SORTERS[sort] || SORTERS.roleName;
    roles.sort((a, b) => sorter(a, b) * (order === 'desc' ? -1 : 1) || a.roleName.localeCompare(b.roleName));
    const total = roles.length;
    return {
      items: roles.slice((page - 1) * pageSize, page * pageSize),
      total,
      page,
      pageSize,
      totalPages: Math.max(1, Math.ceil(total / pageSize)),
      snapshot: storage.snapshotMetadata(snapshot),
      source: snapshot.source,
      isDemoData: snapshot.source === 'demo',
    };
  }

  async function getRole(roleName, snapshotId) {
    const snapshot = await resolveSnapshot(snapshotId);
    if (!snapshot) {
      throw new AppError(404, 'NOT_FOUND', 'No snapshot is available. Collect a snapshot first.');
    }
    const role = snapshot.roles.find((r) => r.role_name === roleName);
    if (!role) {
      throw new AppError(404, 'NOT_FOUND', 'Role not found in the selected snapshot.', { roleName });
    }
    const byRole = await findingsByRole(snapshot);
    const roleErrors = snapshot.collection_errors.filter((e) => e.role_name === roleName);
    return {
      role,
      summary: roleSummary(role, snapshot, byRole),
      findings: (byRole.get(roleName) || []).sort((a, b) => b.risk_score - a.risk_score).map(summarizeFinding),
      collectionErrors: roleErrors,
      snapshot: storage.snapshotMetadata(snapshot),
      isDemoData: snapshot.source === 'demo',
    };
  }

  async function collect({ mode, label }) {
    const result = await engine.collect({ mode: mode || settings.getRuntimeSettings().mode, label });
    return {
      snapshot: result.snapshot,
      analysisReport: result.analysis_report,
      comparisonReport: result.comparison_report,
      isDemoData: result.snapshot.source === 'demo',
    };
  }

  return { listRoles, getRole, collect };
}
