export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];

export const FINDING_TYPE_LABELS = {
  role_created: 'Role created',
  role_deleted: 'Role deleted',
  managed_policy_attached: 'Managed policy attached',
  managed_policy_detached: 'Managed policy detached',
  managed_policy_version_changed: 'Policy version changed',
  inline_policy_added: 'Inline policy added',
  inline_policy_removed: 'Inline policy removed',
  inline_policy_modified: 'Inline policy modified',
  action_expansion: 'Action expansion',
  resource_expansion: 'Resource expansion',
  permission_condition_removed: 'Condition removed',
  trust_policy_change: 'Trust policy change',
  permissions_boundary_change: 'Boundary change',
  max_session_duration_change: 'Session duration',
  role_metadata_change: 'Metadata change',
  analysis_gap: 'Analysis gap',
  posture_risk: 'Posture risk',
};

export const CLASSIFICATION_LABELS = {
  configuration_change: 'Configuration change',
  permission_reduction: 'Permission reduction',
  potential_privilege_expansion: 'Potential privilege expansion',
  potential_trust_exposure: 'Potential trust exposure',
  restrictive_control_removed: 'Restrictive control removed',
  risky_configuration: 'Risky configuration',
  analysis_gap: 'Analysis gap',
};

export function typeLabel(type) {
  return FINDING_TYPE_LABELS[type] || type;
}

export function formatDateTime(value) {
  if (!value) return 'Not available';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function formatDate(value) {
  if (!value) return 'Not available';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleDateString(undefined, { dateStyle: 'medium' });
}

export function relativeTime(value) {
  if (!value) return 'never';
  const diffMs = Date.now() - new Date(value).getTime();
  const minutes = Math.round(diffMs / 60000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} h ago`;
  return `${Math.round(hours / 24)} days ago`;
}

export function shortId(id, keep = 8) {
  if (!id) return '';
  return id.length > keep + 6 ? `${id.slice(0, 5)}…${id.slice(-keep)}` : id;
}

export function lastUsedText(lastUsed) {
  if (!lastUsed || lastUsed.status === 'unavailable') return 'Unavailable';
  if (lastUsed.status === 'not_used_in_tracking_period') return 'Not used in tracking period';
  return `${relativeTime(lastUsed.last_used_date)}${lastUsed.region ? ` (${lastUsed.region})` : ''}`;
}

export function percent(part, total) {
  return total > 0 ? Math.round((part / total) * 100) : 0;
}
