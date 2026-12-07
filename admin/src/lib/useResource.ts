import { useCallback, useEffect, useRef, useState } from 'react';
import { errorMessage } from './api';

export function useResource<T>(load: () => Promise<T>, revision: number) {
  const [data, setData] = useState<T>();
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const generation = useRef(0);
  const reload = useCallback(async () => {
    const current = ++generation.current;
    setLoading(true);
    setError('');
    try {
      const next = await load();
      if (current === generation.current) setData(next);
    } catch (err) {
      if (current === generation.current) setError(errorMessage(err));
    } finally {
      if (current === generation.current) setLoading(false);
    }
  }, [load]);
  useEffect(() => { void reload(); return () => { generation.current++; }; }, [reload, revision]);
  return { data, loading, error, reload };
}
