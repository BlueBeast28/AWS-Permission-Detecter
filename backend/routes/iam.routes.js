import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validateRequest, PATTERNS } from '../middleware/validateRequest.js';
import { iamController } from '../controllers/iam.controller.js';

const collectBody = {
  mode: { type: 'enum', values: ['live', 'demo'] },
  label: { type: 'string', maxLength: 80, pattern: PATTERNS.label },
  confirm: { type: 'boolean', required: true },
};

function requireConfirm(req, res, next) {
  if (req.validated.body.confirm !== true) {
    res.status(400).json({
      error: { code: 'CONFIRMATION_REQUIRED', message: 'Set "confirm": true to start a collection.', requestId: req.id },
    });
    return;
  }
  next();
}

export function iamRoutes(services) {
  const router = Router();
  const controller = iamController(services);

  router.get(
    '/roles',
    validateRequest({
      query: {
        search: { type: 'string', maxLength: 128 },
        sort: { type: 'enum', values: ['roleName', 'createDate', 'lastUsed', 'policyCount', 'riskScore'], default: 'roleName' },
        order: { type: 'enum', values: ['asc', 'desc'], default: 'asc' },
        page: { type: 'integer', min: 1, max: 10000, default: 1 },
        pageSize: { type: 'integer', min: 1, max: 100, default: 20 },
        snapshotId: { type: 'string', pattern: PATTERNS.snapshotId },
      },
    }),
    asyncHandler(controller.listRoles),
  );

  router.get(
    '/roles/:roleName',
    validateRequest({
      params: { roleName: { type: 'string', required: true, pattern: PATTERNS.roleName } },
      query: { snapshotId: { type: 'string', pattern: PATTERNS.snapshotId } },
    }),
    asyncHandler(controller.getRole),
  );

  // POST /api/iam/collect  body: { "mode"?: "live"|"demo", "label"?: string, "confirm": true }
  router.post('/collect', validateRequest({ body: collectBody }), requireConfirm, asyncHandler(controller.collect));

  return router;
}
