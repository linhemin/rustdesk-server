import { useEffect, useState } from 'react';
import { createEventParser } from './api';

export function useLiveSync(token: string, onUpdate: () => void, onUnauthorized: () => void) {
  const [status, setStatus] = useState<'connecting' | 'live' | 'offline'>('connecting');
  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function connect() {
      setStatus('connecting');
      try {
        const response = await fetch('/api/sync/events', {
          headers: { Authorization: `Bearer ${token}`, Accept: 'text/event-stream' },
          signal: controller.signal,
        });
        if (response.status === 401) { onUnauthorized(); return; }
        if (!response.ok || !response.body) throw new Error('Sync unavailable');
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        const parse = createEventParser(event => {
          if (event === 'connected') setStatus('live');
          if (['remark_updated', 'devices_updated', 'ab_updated', 'policy_updated', 'resync'].includes(event)) onUpdate();
        });
        try {
          while (!controller.signal.aborted) {
            const { value, done } = await reader.read();
            if (done) break;
            parse(decoder.decode(value, { stream: true }));
          }
        } finally { reader.releaseLock(); }
      } catch { /* Reconnect after network failure, unless unmounted. */ }
      if (!controller.signal.aborted) {
        setStatus('offline');
        timer = setTimeout(connect, 3000);
      }
    }
    void connect();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [token, onUpdate, onUnauthorized]);
  return status;
}
