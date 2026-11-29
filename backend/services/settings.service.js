import fs from 'node:fs/promises';
import path from 'node:path';
import { AppError } from '../utils/AppError.js';

// Runtime settings that can be changed from the UI. Only non-secret values
// are stored (DATA_DIR/settings.json). AWS credentials are never accepted,
// stored or returned by this service.

const HEALTH_CACHE_MS = 30000;
const SCHEMA_VERSION = '1.0.0';

function validThresholds(t) {
  return (
    t &&
    [t.critical, t.high, t.medium].every((v) => Number.isInteger(v) && v >= 1 && v <= 100) &&
    t.medium < t.high &&
    t.high < t.critical
  );
}

export async function createSettingsService(config, logger, storage) {
  let engine = null;
  let healthCache = { at: 0, value: null };
  let runtime = {
    mode: config.mode,
    riskThresholds: { ...config.riskThresholds },
    updatedAt: null,
    source: 'environment',
  };

  try {
    const saved = JSON.parse(await fs.readFile(config.settingsFile, 'utf8'));
    if (['demo', 'live'].includes(saved.mode) && validThresholds(saved.riskThresholds)) {
      runtime = { mode: saved.mode, riskThresholds: saved.riskThresholds, updatedAt: saved.updatedAt || null, source: 'settings-file' };
    } else {
      logger.warn('ignoring invalid settings file', { file: path.basename(config.settingsFile) });
    }
  } catch (err) {
    if (err.code !== 'ENOENT') logger.warn('could not read settings file', { error: err.message });
  }

  async function persist(next) {
    await fs.mkdir(path.dirname(config.settingsFile), { recursive: true });
    const tmp = `${config.settingsFile}.${process.pid}.tmp`;
    await fs.writeFile(tmp, `${JSON.stringify(next, null, 2)}\n`, 'utf8');
    await fs.rename(tmp, config.settingsFile);
  }

  function getRuntimeSettings() {
    return runtime;
  }

  async function updateSettings({ mode, riskThresholds }) {
    const next = {
      mode: mode ?? runtime.mode,
      riskThresholds: riskThresholds ? { ...runtime.riskThresholds, ...riskThresholds } : runtime.riskThresholds,
    };
    if (!validThresholds(next.riskThresholds)) {
      throw new AppError(400, 'VALIDATION_ERROR', 'Thresholds must be integers with 1 <= medium < high < critical <= 100.');
    }
    const record = { ...next, updatedAt: new Date().toISOString() };
    await persist(record);
    runtime = { ...record, source: 'settings-file' };
    logger.info('settings updated', { mode: runtime.mode });
    return getSafeSettings();
  }

  function getSafeSettings() {
    return {
      mode: runtime.mode,
      isDemoMode: runtime.mode === 'demo',
      riskThresholds: runtime.riskThresholds,
      settingsSource: runtime.source,
      updatedAt: runtime.updatedAt,
      operatingModes: ['demo', 'live'],
      aws: {
        profile: config.awsProfile,
        region: config.awsRegion,
        credentialProvider: 'Boto3 default credential provider chain (profile, environment, SSO, or IAM role)',
      },
      engine: {
        pythonExecutable: path.basename(config.pythonExecutable),
        timeoutSeconds: Math.round(config.engineTimeoutMs / 1000),
      },
      storage: {
        snapshotsDirectory: 'DATA_DIR/snapshots',
        reportsDirectory: 'DATA_DIR/reports',
      },
      frontendOrigins: config.frontendOrigins,
      schemaVersion: SCHEMA_VERSION,
    };
  }

  async function getHealth({ refresh = false } = {}) {
    const now = Date.now();
    if (!refresh && healthCache.value && now - healthCache.at < HEALTH_CACHE_MS) {
      return healthCache.value;
    }
    const dataDirectory = await storage.dataDirStatus();
    let pythonEngine;
    try {
      const report = await engine.health();
      pythonEngine = {
        status: report.status,
        pythonVersion: report.python_version,
        engineVersion: report.engine_version,
        dependencies: report.dependencies,
      };
    } catch (err) {
      pythonEngine = { status: 'unavailable', error: { code: err.code || 'ENGINE_ERROR', message: err.message } };
    }
    const status = pythonEngine.status === 'ok' && dataDirectory.status === 'ok' ? 'ok' : 'degraded';
    const value = {
      status,
      service: 'iam-drift-auditor-backend',
      version: '1.0.0',
      mode: runtime.mode,
      timestamp: new Date().toISOString(),
      uptimeSeconds: Math.round(process.uptime()),
      dependencies: { pythonEngine, dataDirectory, schemas: { status: 'ok', version: SCHEMA_VERSION } },
    };
    healthCache = { at: now, value };
    return value;
  }

  async function testAwsConnection() {
    const result = await engine.testConnection();
    const messages = {
      connected: 'AWS credentials work and the read-only IAM checks passed.',
      partial: 'Credentials work, but some read-only IAM permissions are missing.',
      failed: 'The AWS connection test failed.',
      no_credentials: 'No AWS credentials were found. Configure an AWS CLI profile or use demo mode.',
    };
    return {
      status: result.status,
      message: messages[result.status] || 'Connection test finished.',
      accountId: result.account_id,
      callerArn: result.caller_arn,
      credentialSource: result.credential_source,
      profile: result.profile,
      region: result.region,
      checks: result.checks,
      testedAt: new Date().toISOString(),
    };
  }

  return {
    attachEngine: (instance) => {
      engine = instance;
    },
    getRuntimeSettings,
    getSafeSettings,
    updateSettings,
    getHealth,
    testAwsConnection,
  };
}
