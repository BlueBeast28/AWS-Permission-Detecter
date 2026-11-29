import { api } from './api.js';

export function getSettings(options) {
  return api.get('/settings', options);
}

// Only non-secret settings: { mode?: 'demo'|'live', riskThresholds?: { critical, high, medium } }
export function updateSettings(changes) {
  return api.put('/settings', changes);
}

export function testAwsConnection() {
  return api.post('/settings/test-aws-connection', {}, { timeoutMs: 90000 });
}
