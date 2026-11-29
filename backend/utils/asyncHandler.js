// Express 4 does not forward rejected promises to error middleware; this does.
export const asyncHandler = (handler) => (req, res, next) => {
  Promise.resolve(handler(req, res, next)).catch(next);
};
