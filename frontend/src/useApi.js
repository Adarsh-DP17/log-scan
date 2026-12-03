import { useEffect, useRef, useState } from "react";
import { api } from "./api";

// Load data from the API, with loading / error state and a reload() function.
// Pass `poll` (ms) and a `shouldPoll(data)` test to keep refreshing, e.g. while parsing runs.
// reload() fetches again quietly (no loading flash) and restarts polling if needed.
export function useApi(path, params, { poll, shouldPoll, skip = false } = {}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(!skip);
  const [nonce, setNonce] = useState(0);
  const key = JSON.stringify([path, params]);
  const timer = useRef(null);

  useEffect(() => {
    if (skip || !path) return undefined;
    let cancelled = false;

    const tick = async (quiet) => {
      if (!quiet) setLoading(true);
      try {
        const result = await api(path, { params });
        if (cancelled) return;
        setData(result);
        setError(null);
        if (poll && shouldPoll && shouldPoll(result)) {
          timer.current = setTimeout(() => tick(true), poll);
        }
      } catch (e) {
        if (!cancelled) setError(e);
      } finally {
        if (!cancelled && !quiet) setLoading(false);
      }
    };

    tick(nonce > 0);
    return () => {
      cancelled = true;
      clearTimeout(timer.current);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, skip, nonce]);

  return { data, error, loading, reload: () => setNonce((n) => n + 1), setData };
}
