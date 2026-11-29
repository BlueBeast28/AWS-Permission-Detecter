import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validateRequest } from '../middleware/validateRequest.js';

// GET /api/health -> application status and dependency health (Python engine,
// data directory, schemas). Engine results are cached for 30 seconds.
export function healthRoutes({ settings }) {
  const router = Router();
  router.get(
    '/',
    validateRequest({ query: { refresh: { type: 'boolean', default: false } } }),
    asyncHandler(async (req, res) => {
      const health = await settings.getHealth({ refresh: req.validated.query.refresh });
      // Always 200 while the API itself is up; dependency problems are reported in the body.
      res.json({ data: health });
    }),
  );
  return router;
}
