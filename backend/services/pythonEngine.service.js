import { execFile } from 'node:child_process';
import { AppError } from '../utils/AppError.js';

// Bridge to engine/main.py. The engine is always started with execFile and an
// argument array (no shell), so request values can never be interpreted as
// shell syntax. Every argument passed here has already been validated by
// validateRequest, and the engine validates IDs again.
//
// The engine prints exactly one JSON document on stdout:
//   { ok: true, data } or { ok: false, error: { code, message, details } }

const ENGINE_ERROR_STATUS = {
  USAGE_ERROR: 400,
  NOT_FOUND: 404,
  VALIDATION_ERROR: 422,
  MALFORMED_POLICY: 422,
  SNAPSHOT_CONFLICT: 409,
  AWS_CREDENTIALS_ERROR: 502,
  AWS_ACCESS_DENIED: 403,
  AWS_API_ERROR: 502,
  CONFIG_ERROR: 500,
  STORAGE_ERROR: 500,
  INTERNAL_ERROR: 500,
  INTERRUPTED: 500,
};

const MAX_OUTPUT_BYTES = 64 * 1024 * 1024;
// Commands that write snapshots or reports run one at a time.
const EXCLUSIVE_COMMANDS = new Set(['collect', 'compare', 'analyze', 'demo']);

function safeDetails(details) {
  if (!details || typeof details !== 'object') return undefined;
  const { path, ...rest } = details; // filesystem paths stay server-side
  return Object.keys(rest).length ? rest : undefined;
}

export function createPythonEngine(config, logger, getRuntimeSettings) {
  let activeExclusive = null;

  function buildEnv() {
    const settings = getRuntimeSettings();
    return {
      ...process.env,
      APP_MODE: settings.mode,
      DATA_DIR: config.dataDir,
      AWS_REGION: config.awsRegion,
      ...(config.awsProfile ? { AWS_PROFILE: config.awsProfile } : {}),
      RISK_THRESHOLD_CRITICAL: String(settings.riskThresholds.critical),
      RISK_THRESHOLD_HIGH: String(settings.riskThresholds.high),
      RISK_THRESHOLD_MEDIUM: String(settings.riskThresholds.medium),
      LOG_LEVEL: config.logLevel === 'debug' ? 'debug' : 'info',
      PYTHONIOENCODING: 'utf-8',
      PYTHONUNBUFFERED: '1',
    };
  }

  function run(command, args = [], { timeoutMs = config.engineTimeoutMs } = {}) {
    const exclusive = EXCLUSIVE_COMMANDS.has(command);
    if (exclusive && activeExclusive) {
      return Promise.reject(
        new AppError(409, 'ENGINE_BUSY', `Another engine operation (${activeExclusive}) is running. Try again shortly.`),
      );
    }
    if (exclusive) activeExclusive = command;
    const started = Date.now();

    return new Promise((resolve, reject) => {
      execFile(
        config.pythonExecutable,
        [config.enginePath, command, ...args],
        {
          cwd: config.engineDir,
          env: buildEnv(),
          timeout: timeoutMs,
          killSignal: 'SIGTERM',
          maxBuffer: MAX_OUTPUT_BYTES,
          windowsHide: true,
        },
        (error, stdout, stderr) => {
          if (exclusive) activeExclusive = null;
          const durationMs = Date.now() - started;
          if (stderr) {
            logger.debug('engine stderr', { command, stderr: stderr.slice(-4000) });
          }

          if (error && error.code === 'ENOENT') {
            reject(
              new AppError(503, 'PYTHON_NOT_FOUND', 'The Python executable was not found. Check PYTHON_EXECUTABLE.'),
            );
            return;
          }
          if (error && (error.killed || error.signal) && !stdout) {
            logger.warn('engine timeout', { command, durationMs });
            reject(new AppError(504, 'ENGINE_TIMEOUT', `The engine did not finish within ${Math.round(timeoutMs / 1000)}s.`));
            return;
          }
          if (error && error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
            reject(new AppError(502, 'ENGINE_OUTPUT_TOO_LARGE', 'Engine output exceeded the size limit.'));
            return;
          }

          let payload;
          try {
            payload = JSON.parse(stdout.trim());
          } catch {
            logger.error('engine returned invalid JSON', { command, exitCode: error?.code, stderr: stderr?.slice(-2000) });
            reject(new AppError(502, 'ENGINE_INVALID_OUTPUT', 'The engine returned output that is not valid JSON.'));
            return;
          }

          logger.info('engine command finished', { command, ok: payload.ok, durationMs });
          if (payload.ok === true) {
            resolve(payload.data);
            return;
          }
          const engineError = payload.error || {};
          const code = engineError.code || 'ENGINE_ERROR';
          reject(
            new AppError(
              ENGINE_ERROR_STATUS[code] || 500,
              code,
              engineError.message || 'The engine reported an error.',
              safeDetails(engineError.details),
            ),
          );
        },
      );
    });
  }

  return {
    isBusy: () => activeExclusive,
    collect: ({ mode, label }) => run('collect', ['--mode', mode, ...(label ? ['--label', label] : [])]),
    compare: (baselineId, currentId) => run('compare', ['--baseline', baselineId, '--current', currentId]),
    analyze: (snapshotId) => run('analyze', ['--snapshot', snapshotId]),
    demo: ({ force = false } = {}) => run('demo', force ? ['--force'] : []),
    testConnection: () => run('test-connection', [], { timeoutMs: Math.min(config.engineTimeoutMs, 60000) }),
    health: () => run('health', [], { timeoutMs: 20000 }),
    scoringModel: () => run('scoring-model', [], { timeoutMs: 20000 }),
  };
}
