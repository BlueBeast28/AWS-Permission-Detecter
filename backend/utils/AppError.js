// Error type for expected failures. The message and details are safe to send
// to the client; anything else is reported as a generic internal error.
export class AppError extends Error {
  constructor(status, code, message, details = undefined) {
    super(message);
    this.name = 'AppError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const notFoundError = (what, details) => new AppError(404, 'NOT_FOUND', `${what} not found.`, details);
export const validationError = (message, details) => new AppError(400, 'VALIDATION_ERROR', message, details);
