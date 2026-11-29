// Horizontal bar chart built from plain HTML and CSS. The bar width is passed
// as a CSS custom property; all styling lives in dashboard.css.
export default function BarList({ items, total, emptyText = 'No data yet.' }) {
  const max = Math.max(1, ...items.map((i) => i.value));
  if (!items.length || items.every((i) => i.value === 0)) {
    return <p className="muted">{emptyText}</p>;
  }
  return (
    <ul className="bar-list">
      {items.map((item) => (
        <li key={item.key} className="bar-row">
          <span className="bar-label">{item.label}</span>
          <span className="bar-track" aria-hidden="true">
            <span className={`bar-fill ${item.className || ''}`} style={{ '--bar-pct': `${(item.value / max) * 100}%` }} />
          </span>
          <span className="bar-value">
            {item.value}
            {total ? <span className="muted"> ({Math.round((item.value / total) * 100)}%)</span> : null}
          </span>
        </li>
      ))}
    </ul>
  );
}
