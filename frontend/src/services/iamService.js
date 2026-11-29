import { api, LONG_TIMEOUT_MS } from './api.js';

export function listRoles({ search, sort, order, page, pageSize, snapshotId } = {}, options) {
  return api.get('/iam/roles', { ...options, query: { search, sort, order, page, pageSize, snapshotId } });
}

export function getRole(roleName, snapshotId, options) {
  return api.get(`/iam/roles/${encodeURIComponent(roleName)}`, { ...options, query: { snapshotId } });
}

// Triggers a collection and creates a new snapshot. confirm must be true.
export function collectIam({ mode, label } = {}) {
  return api.post('/iam/collect', { ...(mode ? { mode } : {}), ...(label ? { label } : {}), confirm: true }, { timeoutMs: LONG_TIMEOUT_MS });
}
