import { AppError } from '../utils/AppError.js';

// Shared patterns. IDs are validated before any filesystem path is built.
export const PATTERNS = {
  snapshotId: /^snap-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$/,
  reportId: /^rpt-(cmp|ana)-[0-9a-f]{16}$/,
  findingId: /^fnd-[0-9a-f]{16}$/,
  roleName: /^[\w+=,.@-]{1,64}$/,
  label: /^[A-Za-z0-9 ._:/()-]{1,80}$/,
};

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];
export const FINDING_TYPES = [
  'role_created',
  'role_deleted',
  'managed_policy_attached',
  'managed_policy_detached',
  'managed_policy_version_changed',
  'inline_policy_added',
  'inline_policy_removed',
  'inline_policy_modified',
  'action_expansion',
  'resource_expansion',
  'permission_condition_removed',
  'trust_policy_change',
  'permissions_boundary_change',
  'max_session_duration_change',
  'role_metadata_change',
  'analysis_gap',
  'posture_risk',
];

function checkValue(name, raw, rule) {
  if (raw === undefined || raw === null || raw === '') {
    if (rule.required) return { error: `${name} is required.` };
    return { value: rule.default };
  }
  switch (rule.type) {
    case 'string': {
      if (typeof raw !== 'string') return { error: `${name} must be a string.` };
      const value = rule.trim === false ? raw : raw.trim();
      if (rule.maxLength && value.length > rule.maxLength) return { error: `${name} must be at most ${rule.maxLength} characters.` };
      if (rule.pattern && !rule.pattern.test(value)) return { error: `${name} has an invalid format.` };
      return { value };
    }
    case 'enum': {
      if (typeof raw !== 'string' || !rule.values.includes(raw)) {
        return { error: `${name} must be one of: ${rule.values.join(', ')}.` };
      }
      return { value: raw };
    }
    case 'integer': {
      const value = typeof raw === 'number' ? raw : Number(raw);
      if (!Number.isInteger(value)) return { error: `${name} must be an integer.` };
      if (rule.min !== undefined && value < rule.min) return { error: `${name} must be >= ${rule.min}.` };
      if (rule.max !== undefined && value > rule.max) return { error: `${name} must be <= ${rule.max}.` };
      return { value };
    }
    case 'boolean': {
      if (typeof raw === 'boolean') return { value: raw };
      if (raw === 'true' || raw === 'false') return { value: raw === 'true' };
      return { error: `${name} must be a boolean.` };
    }
    case 'date': {
      if (typeof raw !== 'string' || !/^\d{4}-\d{2}-\d{2}([T ][\d:.]+(Z|[+-]\d{2}:?\d{2})?)?$/.test(raw) || Number.isNaN(Date.parse(raw))) {
        return { error: `${name} must be an ISO 8601 date.` };
      }
      return { value: new Date(raw).toISOString() };
    }
    case 'object': {
      if (typeof raw !== 'object' || Array.isArray(raw)) return { error: `${name} must be an object.` };
      return validateFields(raw, rule.fields, name, rule.allowUnknown);
    }
    default:
      return { error: `${name} has an unsupported validation rule.` };
  }
}

function validateFields(source, fields, prefix = '', allowUnknown = false) {
  const value = {};
  const errors = [];
  const input = source ?? {};
  if (!allowUnknown) {
    for (const key of Object.keys(input)) {
      if (!Object.hasOwn(fields, key)) errors.push(`${prefix ? `${prefix}.` : ''}${key} is not an allowed field.`);
    }
  }
  for (const [key, rule] of Object.entries(fields)) {
    const name = prefix ? `${prefix}.${key}` : key;
    const result = checkValue(name, input[key], rule);
    if (result.error) errors.push(result.error);
    else if (result.errors) errors.push(...result.errors);
    else if (result.value !== undefined) value[key] = result.value;
  }
  return errors.length ? { errors } : { value };
}

// Usage: validateRequest({ params: {...}, query: {...}, body: {...} })
// Validated, typed values are placed on req.validated.{params,query,body}.
// Query strings may contain unknown keys (ignored); bodies may not.
export function validateRequest(schema = {}) {
  return (req, res, next) => {
    const validated = {};
    const errors = [];
    for (const part of ['params', 'query', 'body']) {
      if (!schema[part]) {
        validated[part] = {};
        continue;
      }
      const source = part === 'body' ? req.body ?? {} : req[part];
      if (part === 'body' && (typeof source !== 'object' || Array.isArray(source))) {
        errors.push('Request body must be a JSON object.');
        continue;
      }
      const result = validateFields(source, schema[part], '', part === 'query');
      if (result.errors) errors.push(...result.errors);
      else validated[part] = result.value;
    }
    if (errors.length) {
      next(new AppError(400, 'VALIDATION_ERROR', 'Request validation failed.', { errors }));
      return;
    }
    req.validated = validated;
    next();
  };
}
