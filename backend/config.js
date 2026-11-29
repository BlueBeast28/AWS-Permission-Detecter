// Central configuration. Reads backend/.env (if present) and process.env.
// Only non-secret values live here; AWS credentials are resolved by the
// Python engine through Boto3's credential provider chain.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

export const BACKEND_DIR = path.dirname(fileURLToPath(import.meta.url));

dotenv.config({ path: path.join(BACKEND_DIR, '.env') });

function resolveFromBackend(value) {
  return path.isAbsolute(value) ? value : path.resolve(BACKEND_DIR, value);
}

function intFrom(env, name, fallback, { min, max } = {}) {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const value = Number.parseInt(raw, 10);
  if (!Number.isInteger(value) || (min !== undefined && value < min) || (max !== undefined && value > max)) {
    throw new Error(`Invalid value for ${name}: expected an integer${min !== undefined ? ` between ${min} and ${max}` : ''}.`);
  }
  return value;
}

export function loadConfig(env = process.env) {
  const mode = (env.APP_MODE || 'demo').toLowerCase();
  if (!['demo', 'live'].includes(mode)) {
    throw new Error('APP_MODE must be "demo" or "live".');
  }
  const dataDir = resolveFromBackend(env.DATA_DIR || '../data');
  const enginePath = resolveFromBackend(env.ENGINE_PATH || '../engine/main.py');
  const thresholds = {
    critical: intFrom(env, 'RISK_THRESHOLD_CRITICAL', 90, { min: 1, max: 100 }),
    high: intFrom(env, 'RISK_THRESHOLD_HIGH', 70, { min: 1, max: 100 }),
    medium: intFrom(env, 'RISK_THRESHOLD_MEDIUM', 40, { min: 1, max: 100 }),
  };
  if (!(thresholds.medium < thresholds.high && thresholds.high < thresholds.critical)) {
    throw new Error('Risk thresholds must satisfy medium < high < critical.');
  }

  return Object.freeze({
    nodeEnv: env.NODE_ENV || 'development',
    mode,
    demoAutoSeed: (env.DEMO_AUTO_SEED || 'true').toLowerCase() !== 'false',
    host: env.BACKEND_HOST || '127.0.0.1',
    port: intFrom(env, 'BACKEND_PORT', 4000, { min: 1, max: 65535 }),
    frontendOrigins: (env.FRONTEND_ORIGIN || 'http://localhost:5173')
      .split(',')
      .map((origin) => origin.trim())
      .filter(Boolean),
    pythonExecutable: env.PYTHON_EXECUTABLE || (process.platform === 'win32' ? 'python' : 'python3'),
    enginePath,
    engineDir: path.dirname(enginePath),
    engineTimeoutMs: intFrom(env, 'ENGINE_TIMEOUT_MS', 180000, { min: 1000, max: 1800000 }),
    dataDir,
    snapshotsDir: path.join(dataDir, 'snapshots'),
    reportsDir: path.join(dataDir, 'reports'),
    settingsFile: path.join(dataDir, 'settings.json'),
    schemasDir: resolveFromBackend(env.SCHEMAS_DIR || '../shared/schemas'),
    awsProfile: env.AWS_PROFILE ? env.AWS_PROFILE.trim() || null : null,
    awsRegion: env.AWS_REGION || 'us-east-1',
    riskThresholds: Object.freeze(thresholds),
    bodyLimit: env.REQUEST_BODY_LIMIT || '100kb',
    logLevel: (env.LOG_LEVEL || 'info').toLowerCase(),
  });
}
