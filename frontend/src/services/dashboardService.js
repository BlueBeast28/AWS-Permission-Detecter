import { api } from './api.js';

export function getDashboardSummary(options) {
  return api.get('/dashboard/summary', options);
}

export function getHealth({ refresh = false, ...options } = {}) {
  return api.get('/health', { ...options, query: refresh ? { refresh: true } : undefined });
}
