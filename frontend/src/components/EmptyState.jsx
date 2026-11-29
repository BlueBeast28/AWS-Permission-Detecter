export default function EmptyState({ title, message, action, compact = false }) {
  return (
    <div className={`empty-state${compact ? ' compact' : ''}`}>
      <svg className="empty-icon" viewBox="0 0 24 24" aria-hidden="true">
        <path d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5l-8-3zm0 4a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3zm1.5 11h-3v-1.5h.75V12h-.75v-1.5h2.25v5h.75V17z" />
      </svg>
      <h2 className="empty-title">{title}</h2>
      {message && <p className="empty-message">{message}</p>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}
