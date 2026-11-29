export default function ErrorMessage({ error, title = 'Something went wrong', onRetry }) {
  if (!error) return null;
  const message = typeof error === 'string' ? error : error.message;
  const details = error?.details?.errors || (error?.details?.missing_permission ? [`Missing permission: ${error.details.missing_permission}`] : null);
  return (
    <div className="error-box" role="alert">
      <div className="error-title">{title}</div>
      <p>{message}</p>
      {details && (
        <ul className="error-details">
          {details.map((d) => (
            <li key={d}>{d}</li>
          ))}
        </ul>
      )}
      {(error?.code || error?.requestId) && (
        <p className="error-meta">
          {error.code && <span>Code: {error.code}</span>}
          {error.requestId && <span> · Request ID: {error.requestId}</span>}
        </p>
      )}
      {onRetry && (
        <button type="button" className="btn btn-secondary btn-sm" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}
