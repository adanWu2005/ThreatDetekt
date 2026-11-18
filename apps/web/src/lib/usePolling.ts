import { useCallback, useEffect, useRef, useState } from "react";

export interface Polled<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  refresh: () => void;
}

/** Fetch now, then every `intervalMs` (null = once). Re-runs from scratch whenever `resetKey` changes. */
export function usePolling<T>(fetcher: () => Promise<T>, intervalMs: number | null, resetKey: string): Polled<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const fetcherRef = useRef(fetcher);
  useEffect(() => {
    fetcherRef.current = fetcher;
  });

  useEffect(() => {
    let cancelled = false;
    setData(null);
    setLoading(true);
    const run = async () => {
      try {
        const value = await fetcherRef.current();
        if (!cancelled) {
          setData(value);
          setError(null);
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void run();
    const id = intervalMs === null ? null : window.setInterval(() => void run(), intervalMs);
    return () => {
      cancelled = true;
      if (id !== null) window.clearInterval(id);
    };
  }, [intervalMs, resetKey, tick]);

  const refresh = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, refresh };
}
