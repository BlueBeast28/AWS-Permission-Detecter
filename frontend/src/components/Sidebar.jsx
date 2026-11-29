import { NavLink } from 'react-router-dom';

const ICONS = {
  dashboard: 'M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z',
  roles: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zm0 2c-4 0-8 2-8 5v2h16v-2c0-3-4-5-8-5z',
  findings: 'M12 2 1 21h22L12 2zm1 15h-2v-2h2v2zm0-4h-2V9h2v4z',
  risk: 'M4 20h3V10H4v10zm6.5 0h3V4h-3v16zM17 20h3v-7h-3v7z',
  snapshots: 'M4 4h16v4H4V4zm0 6h16v4H4v-4zm0 6h16v4H4v-4z',
  settings: 'M19.4 13a7.5 7.5 0 0 0 0-2l2.1-1.6-2-3.5-2.5 1a7.6 7.6 0 0 0-1.7-1L15 3h-4l-.3 2.9a7.6 7.6 0 0 0-1.7 1l-2.5-1-2 3.5L6.6 11a7.5 7.5 0 0 0 0 2l-2.1 1.6 2 3.5 2.5-1a7.6 7.6 0 0 0 1.7 1L11 21h4l.3-2.9a7.6 7.6 0 0 0 1.7-1l2.5 1 2-3.5-2.1-1.6zM13 15a3 3 0 1 1 0-6 3 3 0 0 1 0 6z',
};

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: 'dashboard', end: true },
  { to: '/roles', label: 'IAM Roles', icon: 'roles' },
  { to: '/findings', label: 'Drift Findings', icon: 'findings' },
  { to: '/risk', label: 'Risk Analysis', icon: 'risk' },
  { to: '/snapshots', label: 'Snapshots', icon: 'snapshots' },
  { to: '/settings', label: 'Settings', icon: 'settings' },
];

function Icon({ name }) {
  return (
    <svg className="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <path d={ICONS[name]} />
    </svg>
  );
}

export default function Sidebar({ open, onClose }) {
  return (
    <aside className={`sidebar${open ? ' is-open' : ''}`} aria-label="Primary navigation">
      <div className="sidebar-brand">
        <svg className="brand-mark" viewBox="0 0 32 32" aria-hidden="true">
          <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" />
          <path className="brand-check" d="m11 16 4 4 7-8" />
        </svg>
        <div>
          <div className="brand-name">IAM Drift Auditor</div>
          <div className="brand-tagline">AWS IAM security</div>
        </div>
        <button type="button" className="sidebar-close" onClick={onClose} aria-label="Close navigation">×</button>
      </div>
      <nav>
        <ul className="nav-list">
          {NAV_ITEMS.map((item) => (
            <li key={item.to}>
              <NavLink to={item.to} end={item.end} className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}>
                <Icon name={item.icon} />
                <span>{item.label}</span>
              </NavLink>
            </li>
          ))}
        </ul>
      </nav>
      <div className="sidebar-footer">
        <p>Read-only detection and reporting. No changes are made to AWS.</p>
      </div>
    </aside>
  );
}
