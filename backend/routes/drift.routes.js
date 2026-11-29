import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validateRequest, PATTERNS, SEVERITIES, FINDING_TYPES } from '../middleware/validateRequest.js';
import { driftController } from '../controllers/drift.controller.js';

export function driftRoutes(services) {
  const router = Router();
  const controller = driftController(services);

  // GET /api/drift/findings?severity=&type=&role=&from=&to=&category=&source=&scope=&reportId=&page=&pageSize=
  router.get(
    '/findings',
    validateRequest({
      query: {
        severity: { type: 'enum', values: SEVERITIES },
        type: { type: 'enum', values: FINDING_TYPES },
        role: { type: 'string', maxLength: 64 },
        from: { type: 'date' },
        to: { type: 'date' },
        category: { type: 'enum', values: ['drift', 'posture'] },
        source: { type: 'enum', values: ['live', 'demo'] },
        scope: { type: 'enum', values: ['latest', 'all'], default: 'latest' },
        reportId: { type: 'string', pattern: PATTERNS.reportId },
        minScore: { type: 'integer', min: 0, max: 100 },
        sort: { type: 'enum', values: ['risk_score', 'detected_at', 'role_name'], default: 'risk_score' },
        order: { type: 'enum', values: ['asc', 'desc'], default: 'desc' },
        page: { type: 'integer', min: 1, max: 10000, default: 1 },
        pageSize: { type: 'integer', min: 1, max: 200, default: 25 },
      },
    }),
    asyncHandler(controller.listFindings),
  );

  router.get(
    '/findings/:findingId',
    validateRequest({ params: { findingId: { type: 'string', required: true, pattern: PATTERNS.findingId } } }),
    asyncHandler(controller.getFinding),
  );

  // POST /api/drift/compare  body: { "baselineSnapshotId": "snap-...", "currentSnapshotId": "snap-..." }
  router.post(
    '/compare',
    validateRequest({
      body: {
        baselineSnapshotId: { type: 'string', required: true, pattern: PATTERNS.snapshotId },
        currentSnapshotId: { type: 'string', required: true, pattern: PATTERNS.snapshotId },
      },
    }),
    asyncHandler(controller.compare),
  );

  router.get(
    '/summary',
    validateRequest({ query: { source: { type: 'enum', values: ['live', 'demo'] } } }),
    asyncHandler(controller.summary),
  );

  router.get('/scoring-model', asyncHandler(controller.scoringModel));

  return router;
}
