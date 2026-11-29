import { AppError } from '../utils/AppError.js';

// Centralized error handler. Every error response has the same shape:
// { "error": { "code": "...", "message": "...", "details": {...}, "requestId": "..." } }
// Stack traces and internal messages are logged server-side only.
export function errorHandler(logger) {
  // Express identifies error middleware by its four arguments.
  // eslint-disable-next-line no-unused-vars
  return (err, req, res, next) => {
    let status = 500;
    let code = 'INTERNAL_ERROR';
    let message = 'An unexpected error occurred.';
    let details;

    if (err instanceof AppError) {
      ({ status, code, message, details } = err);
    } else if (err?.type === 'entity.parse.failed') {
      status = 400;
      code = 'INVALID_JSON';
      message = 'Request body is not valid JSON.';
    } else if (err?.type === 'entity.too.large') {
      status = 413;
      code = 'PAYLOAD_TOO_LARGE';
      message = 'Request body exceeds the configured size limit.';
    } else if (err?.type === 'encoding.unsupported' || err?.type === 'charset.unsupported') {
      status = 415;
      code = 'UNSUPPORTED_ENCODING';
      message = 'Unsupported request encoding.';
    }

    if (status >= 500) {
      logger.error('Request failed', {
        requestId: req.id,
        method: req.method,
        path: req.path,
        code,
        error: err?.message,
        stack: err instanceof AppError ? undefined : err?.stack,
      });
    } else {
      logger.warn('Request rejected', { requestId: req.id, method: req.method, path: req.path, status, code });
    }

    if (res.headersSent) {
      return;
    }
    res.status(status).json({
      error: { code, message, ...(details !== undefined ? { details } : {}), requestId: req.id },
    });
  };
}
