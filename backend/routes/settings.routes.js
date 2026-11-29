import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validateRequest } from '../middleware/validateRequest.js';
import { settingsController } from '../controllers/settings.controller.js';

export function settingsRoutes(services) {
  const router = Router();
  const controller = settingsController(services);

  router.get('/', asyncHandler(controller.get));

  // PUT /api/settings  body: { "mode"?: "demo"|"live", "riskThresholds"?: { critical, high, medium } }
  // Only non-secret settings can be changed. There is deliberately no way to submit AWS credentials.
  router.put(
    '/',
    validateRequest({
      body: {
        mode: { type: 'enum', values: ['demo', 'live'] },
        riskThresholds: {
          type: 'object',
          fields: {
            critical: { type: 'integer', min: 1, max: 100, required: true },
            high: { type: 'integer', min: 1, max: 100, required: true },
            medium: { type: 'integer', min: 1, max: 100, required: true },
          },
        },
      },
    }),
    asyncHandler(controller.update),
  );

  router.post('/test-aws-connection', asyncHandler(controller.testAwsConnection));

  return router;
}
