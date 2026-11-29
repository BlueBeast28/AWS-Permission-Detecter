import { AppError } from '../utils/AppError.js';

// Unknown routes return the standard JSON error shape instead of Express's HTML page.
export function notFound(req, res, next) {
  next(new AppError(404, 'ROUTE_NOT_FOUND', `No route for ${req.method} ${req.path}.`));
}
