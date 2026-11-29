import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validateRequest, PATTERNS } from '../middleware/validateRequest.js';
import { snapshotsController } from '../controllers/snapshots.controller.js';

const snapshotParam = { snapshotId: { type: 'string', required: true, pattern: PATTERNS.snapshotId } };

export function snapshotsRoutes(services) {
  const router = Router();
  const controller = snapshotsController(services);

  router.get(
    '/',
    validateRequest({ query: { source: { type: 'enum', values: ['live', 'demo'] } } }),
    asyncHandler(controller.list),
  );

  // POST /api/snapshots  body: { "mode": "live"|"demo", "label"?: string }
  router.post(
    '/',
    validateRequest({
      body: {
        mode: { type: 'enum', values: ['live', 'demo'], required: true },
        label: { type: 'string', maxLength: 80, pattern: PATTERNS.label },
      },
    }),
    asyncHandler(controller.create),
  );

  // POST /api/snapshots/demo  body: { "force"?: boolean } - generate synthetic demo data
  router.post(
    '/demo',
    validateRequest({ body: { force: { type: 'boolean', default: false } } }),
    asyncHandler(controller.seedDemo),
  );

  router.get('/:snapshotId', validateRequest({ params: snapshotParam }), asyncHandler(controller.get));
  router.get('/:snapshotId/findings', validateRequest({ params: snapshotParam }), asyncHandler(controller.findings));

  return router;
}
