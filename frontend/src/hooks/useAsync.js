import { useCallback, useEffect, useRef, useState } from 'react';

// Runs an async loader when its dependencies change and exposes
// { data, error, loading, reload }. Stale responses are ignored.
export function useAsync(loader, deps = []) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const requestId = useRef(0);

  const run = useCallback(() => {
    const id = ++requestId.current;
    const controller = new AbortController();
    setState((prev) => ({ ...prev, loading: true, error: null }));
    loader({ signal: controller.signal })
      .then((data) => {
        if (id === requestId.current) setState({ data, error: null, loading: false });
      })
      .catch((error) => {
        if (controller.signal.aborted || id !== requestId.current) return;
        setState((prev) => ({ data: prev.data, error, loading: false }));
      });
    return controller;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  useEffect(() => {
    const controller = run();
    return () => controller.abort();
  }, [run]);

  return { ...state, reload: run };
}

// Debounces a changing value (used for search inputs).
export function useDebouncedValue(value, delayMs = 300) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(value), delayMs);
    return () => clearTimeout(timer);
  }, [value, delayMs]);
  return debounced;
}
