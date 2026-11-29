import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { getHealth } from '../services/dashboardService.js';

const AppStatusContext = createContext(null);
const POLL_MS = 60000;

// Shares backend health and the active operating mode with the header and pages.
export function AppStatusProvider({ children }) {
  const [status, setStatus] = useState({ health: null, error: null, checkedAt: null });

  const refresh = useCallback(async (force = false) => {
    try {
      const health = await getHealth({ refresh: force });
      setStatus({ health, error: null, checkedAt: new Date() });
    } catch (error) {
      setStatus({ health: null, error, checkedAt: new Date() });
    }
  }, []);

  useEffect(() => {
    refresh();
    const timer = setInterval(() => refresh(), POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  const value = {
    ...status,
    mode: status.health?.mode || null,
    backendOnline: Boolean(status.health),
    refresh,
  };
  return <AppStatusContext.Provider value={value}>{children}</AppStatusContext.Provider>;
}

export function useAppStatus() {
  const context = useContext(AppStatusContext);
  if (!context) throw new Error('useAppStatus must be used inside AppStatusProvider');
  return context;
}
