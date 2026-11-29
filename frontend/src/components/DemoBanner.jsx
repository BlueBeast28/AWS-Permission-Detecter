// Shown on every page whose data comes from synthetic demo snapshots.
export default function DemoBanner({ show, message }) {
  if (!show) return null;
  return (
    <div className="demo-banner" role="note">
      <strong>Demo data.</strong>{' '}
      {message || 'Everything on this page is synthetic and does not describe a real AWS account.'}
    </div>
  );
}
