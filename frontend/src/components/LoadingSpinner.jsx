export default function LoadingSpinner({ label = 'Loading…', inline = false }) {
  return (
    <div className={`loading${inline ? ' loading-inline' : ''}`} role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}
