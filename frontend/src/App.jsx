import { Link, Route, Routes } from 'react-router-dom';
import Layout from './components/Layout.jsx';
import EmptyState from './components/EmptyState.jsx';
import Dashboard from './pages/Dashboard.jsx';
import IAMRoles from './pages/IAMRoles.jsx';
import DriftFindings from './pages/DriftFindings.jsx';
import RiskAnalysis from './pages/RiskAnalysis.jsx';
import Snapshots from './pages/Snapshots.jsx';
import Settings from './pages/Settings.jsx';

function NotFound() {
  return (
    <EmptyState
      title="Page not found"
      message="The page you requested does not exist."
      action={<Link className="btn btn-primary" to="/">Back to dashboard</Link>}
    />
  );
}

export default function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Dashboard />} />
        <Route path="roles" element={<IAMRoles />} />
        <Route path="roles/:roleName" element={<IAMRoles />} />
        <Route path="findings" element={<DriftFindings />} />
        <Route path="findings/:findingId" element={<DriftFindings />} />
        <Route path="risk" element={<RiskAnalysis />} />
        <Route path="snapshots" element={<Snapshots />} />
        <Route path="settings" element={<Settings />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
