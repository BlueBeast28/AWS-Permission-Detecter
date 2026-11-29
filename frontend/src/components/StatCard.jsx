export default function StatCard({ label, value, hint, tone = 'default', children }) {
  return (
    <section className={`stat-card tone-${tone}`} aria-label={label}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {hint && <div className="stat-hint">{hint}</div>}
      {children}
    </section>
  );
}
