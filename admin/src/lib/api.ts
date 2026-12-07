import type { Api } from '../types';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) { super(message); this.status = status; }
}

export function createApi(token: string, onUnauthorized: () => void): Api {
  return async <T>(path: string, init: RequestInit = {}): Promise<T> => {
    const headers = new Headers(init.headers);
    if (init.body) headers.set('Content-Type', 'application/json');
    if (token) headers.set('Authorization', `Bearer ${token}`);
    const response = await fetch(path, { ...init, headers });
    if (response.status === 401 || (response.status === 403 && path.startsWith('/api/admin/'))) onUnauthorized();
    const body = await response.text();
    let data;
    try { data = body ? JSON.parse(body) : {}; }
    catch { throw new ApiError(`HTTP ${response.status}: Invalid server response`, response.status); }
    if (!response.ok || data.error) {
      throw new ApiError(data.error || `HTTP ${response.status}`, response.status);
    }
    return data as T;
  };
}

export const jsonBody = (values: unknown) => JSON.stringify(values);
export const errorMessage = (error: unknown) => error instanceof Error ? error.message : String(error);

// Feed arbitrary network chunks: SSE frames may span chunks and use CRLF.
export function createEventParser(onEvent: (event: string) => void) {
  let buffer = '';
  return (chunk: string) => {
    buffer += chunk;
    let match;
    while ((match = /\r?\n\r?\n/.exec(buffer))) {
      const block = buffer.slice(0, match.index);
      buffer = buffer.slice(match.index + match[0].length);
      const event = block.split(/\r?\n/).find(line => line.startsWith('event:'));
      if (event) onEvent(event.slice(6).trim());
    }
  };
}
