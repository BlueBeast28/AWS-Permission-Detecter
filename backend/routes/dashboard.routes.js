import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { dashboardController } from '../controllers/dashboard.controller.js';

export function dashboardRoutes(services) {
  const router = Router();
  const controller = dashboardController(services);
  router.get('/summary', asyncHandler(controller.summary));
  return router;
}
