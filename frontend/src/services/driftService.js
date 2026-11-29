import { api, LONG_TIMEOUT_MS } from './api.js';

export function listFindings(filters = {}, options) {
  return api.get('/drift/findings', { ...options, query: filters });
}

export function getFinding(findingId, options) {
  return api.get(`/drift/findings/${encodeURIComponent(findingId)}`, options);
}

export function compareSnapshots(baselineSnapshotId, currentSnapshotId) {
  return api.post('/drift/compare', { baselineSnapshotId, currentSnapshotId }, { timeoutMs: LONG_TIMEOUT_MS });
}

export function getDriftSummary(source, options) {
  return api.get('/drift/summary', { ...options, query: { source } });
}

export function getScoringModel(options) {
  return api.get('/drift/scoring-model', options);
}
