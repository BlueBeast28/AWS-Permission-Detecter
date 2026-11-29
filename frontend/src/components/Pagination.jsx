export default function Pagination({ page, totalPages, total, onPageChange, label = 'items' }) {
  if (!total) return null;
  return (
    <nav className="pagination" aria-label="Pagination">
      <span className="pagination-info">
        Page {page} of {totalPages} · {total} {label}
      </span>
      <div className="pagination-buttons">
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => onPageChange(page - 1)} disabled={page <= 1}>
          Previous
        </button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => onPageChange(page + 1)} disabled={page >= totalPages}>
          Next
        </button>
      </div>
    </nav>
  );
}
