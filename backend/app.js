import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { requestLogger } from './middleware/requestLogger.js';
import { notFound } from './middleware/notFound.js';
import { errorHandler } from './middleware/errorHandler.js';
import { healthRoutes } from './routes/health.routes.js';
import { dashboardRoutes } from './routes/dashboard.routes.js';
import { iamRoutes } from './routes/iam.routes.js';
import { driftRoutes } from './routes/drift.routes.js';
import { snapshotsRoutes } from './routes/snapshots.routes.js';
import { settingsRoutes } from './routes/settings.routes.js';
import { createLogger } from './utils/logger.js';
import { createServices } from './services/index.js';

// Builds the Express application. Kept separate from server.js so tests can
// create an app against a temporary data directory without opening a port.
export async function createApp(config, { logger = createLogger(config.logLevel), services } = {}) {
  const svc = services || (await createServices(config, logger));
  const app = express();

  app.disable('x-powered-by');
  app.use(helmet());
  app.use(
    cors({
      origin(origin, callback) {
        // Requests without an Origin header (curl, server-to-server) are allowed;
        // browsers are restricted to the configured frontend origin(s).
        callback(null, !origin || config.frontendOrigins.includes(origin));
      },
      methods: ['GET', 'POST', 'PUT', 'OPTIONS'],
      allowedHeaders: ['Content-Type'],
      maxAge: 600,
    }),
  );
  app.use(requestLogger(logger));
  app.use(express.json({ limit: config.bodyLimit, strict: true }));

  app.use('/api/health', healthRoutes(svc));
  app.use('/api/dashboard', dashboardRoutes(svc));
  app.use('/api/iam', iamRoutes(svc));
  app.use('/api/drift', driftRoutes(svc));
  app.use('/api/snapshots', snapshotsRoutes(svc));
  app.use('/api/settings', settingsRoutes(svc));

  app.use(notFound);
  app.use(errorHandler(logger));

  app.locals.services = svc;
  return app;
}
