import { api, LONG_TIMEOUT_MS } from './api.js';

export function listSnapshots(source, options) {
  return api.get('/snapshots', { ...options, query: { source } });
}

export function getSnapshot(snapshotId, options) {
  return api.get(`/snapshots/${encodeURIComponent(snapshotId)}`, options);
}

export function getSnapshotFindings(snapshotId, options) {
  return api.get(`/snapshots/${encodeURIComponent(snapshotId)}/findings`, options);
}

// Request contract: { mode: 'live' | 'demo', label?: string }
export function createSnapshot({ mode, label }) {
  return api.post('/snapshots', { mode, ...(label ? { label } : {}) }, { timeoutMs: LONG_TIMEOUT_MS });
}

export function seedDemoData(force = false) {
  return api.post('/snapshots/demo', { force }, { timeoutMs: LONG_TIMEOUT_MS });
}
