import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '../api/client.js';

/**
 * Carga un recurso GET y opcionalmente lo refresca cada `interval` ms
 * (solo mientras la pestaña está visible).
 */
export function useResource(path, { interval } = {}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(true);
  const active = useRef(true);

  const reload = useCallback(async () => {
    if (!path) return;
    try {
      const result = await api.get(path);
      if (active.current) {
        setData(result);
        setError(null);
      }
    } catch (err) {
      if (active.current) setError(err);
    } finally {
      if (active.current) setLoading(false);
    }
  }, [path]);

  useEffect(() => {
    active.current = true;
    setLoading(true);
    reload();
    let id;
    if (interval) id = setInterval(() => !document.hidden && reload(), interval);
    return () => {
      active.current = false;
      clearInterval(id);
    };
  }, [reload, interval]);

  return { data, error, loading, reload, setData };
}

/** Ejecuta una acción async mostrando toast de éxito/error y marcando "busy". */
export function useAction(feedback) {
  const [busy, setBusy] = useState(null);
  const run = useCallback(async (key, fn, successMessage) => {
    setBusy(key);
    try {
      const result = await fn();
      if (successMessage) feedback.toast(successMessage);
      return result;
    } catch (err) {
      feedback.toast(err.message, 'error');
      return undefined;
    } finally {
      setBusy(null);
    }
  }, [feedback]);
  return { busy, run };
}
