import { useLocation } from 'react-router-dom';
import { useAppStatus } from '../context/AppStatusContext.jsx';

const TITLES = [
  ['/roles', 'IAM Roles'],
  ['/findings', 'Drift Findings'],
  ['/risk', 'Risk Analysis'],
  ['/snapshots', 'Snapshots'],
  ['/settings', 'Settings'],
];

function pageTitle(pathname) {
  const match = TITLES.find(([prefix]) => pathname.startsWith(prefix));
  return match ? match[1] : 'Security Overview';
}

export default function Header({ onMenuClick }) {
  const { pathname } = useLocation();
  const { health, error, mode } = useAppStatus();
  const engineOk = health?.dependencies?.pythonEngine?.status === 'ok';
  const status = error ? 'offline' : !health ? 'checking' : health.status === 'ok' ? 'online' : 'degraded';
  const statusText = {
    offline: 'Backend offline',
    checking: 'Checking backend…',
    online: 'All systems operational',
    degraded: engineOk ? 'Degraded' : 'Python engine unavailable',
  }[status];

  return (
    <header className="app-header">
      <button type="button" className="menu-button" onClick={onMenuClick} aria-label="Toggle navigation">
        <span />
        <span />
        <span />
      </button>
      <h1 className="page-title">{pageTitle(pathname)}</h1>
      <div className="header-status">
        {mode && (
          <span className={`mode-pill mode-${mode}`} title={mode === 'demo' ? 'Synthetic data only' : 'Live AWS collection'}>
            {mode === 'demo' ? 'DEMO' : 'LIVE'}
            <span className="hide-sm">{mode === 'demo' ? ' MODE · synthetic data' : ' MODE'}</span>
          </span>
        )}
        <span className={`status-indicator status-${status}`} role="status">
          <span className="status-dot" aria-hidden="true" />
          {statusText}
        </span>
      </div>
    </header>
  );
}
