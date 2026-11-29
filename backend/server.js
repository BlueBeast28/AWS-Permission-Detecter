import { loadConfig } from './config.js';
import { createApp } from './app.js';
import { createLogger } from './utils/logger.js';

const config = loadConfig();
const logger = createLogger(config.logLevel);

const app = await createApp(config, { logger });
const { services } = app.locals;

if (config.host === '0.0.0.0' || config.host === '::') {
  logger.warn(
    'Binding to all network interfaces. This API has no authentication; only do this inside a container or behind an authenticating proxy.',
    { host: config.host },
  );
}

const server = app.listen(config.port, config.host, () => {
  logger.info('IAM Drift Auditor API listening', {
    url: `http://${config.host}:${config.port}/api`,
    mode: services.settings.getRuntimeSettings().mode,
  });
});

// In demo mode, generate synthetic snapshots on first start so the dashboard has data.
if (config.demoAutoSeed && services.settings.getRuntimeSettings().mode === 'demo') {
  services.snapshots
    .seedDemoIfEmpty()
    .then((result) => logger.info('demo data check complete', { status: result.status }))
    .catch((err) => logger.warn('demo data seeding failed', { code: err.code, error: err.message }));
}

function shutdown(signal) {
  logger.info('shutting down', { signal });
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
