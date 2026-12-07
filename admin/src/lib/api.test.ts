import assert from 'node:assert/strict';
import { afterEach, mock, test } from 'node:test';
import { ApiError, createApi, createEventParser } from './api.ts';

afterEach(() => mock.restoreAll());

test('authenticated mutations send JSON and bearer auth and surface server errors', async () => {
  mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    assert.equal(path, '/api/admin/users');
    assert.equal(init.method, 'POST');
    const headers = new Headers(init.headers);
    assert.equal(headers.get('Authorization'), 'Bearer test-token');
    assert.equal(headers.get('Content-Type'), 'application/json');
    assert.equal(init.body, '{"name":"alice"}');
    return new Response('{"error":"User already exists"}', { status: 400 });
  });
  const api = createApi('test-token', () => assert.fail('400 must not sign out'));
  await assert.rejects(api('/api/admin/users', { method: 'POST', body: '{"name":"alice"}' }),
    (error: unknown) => error instanceof ApiError && error.status === 400 && error.message === 'User already exists');
});

test('an expired session signs out even if the server returns a non-JSON response', async () => {
  let revoked = false;
  mock.method(globalThis, 'fetch', async () => new Response('Unauthorized', { status: 401 }));
  await assert.rejects(createApi('expired', () => { revoked = true; })('/api/admin/overview'), ApiError);
  assert.equal(revoked, true);
});

test('sync recognizes fragmented LF and CRLF events without dispatching keepalive comments', () => {
  const events: string[] = [];
  const parse = createEventParser(event => events.push(event));
  parse(': keepalive\n\neve');
  parse('nt: connected\r');
  parse('\ndata: {}\r\n\r');
  assert.deepEqual(events, []);
  parse('\nevent: policy_updated\ndata: {}\n\nevent: remark_updated\n');
  assert.deepEqual(events, ['connected', 'policy_updated']);
  parse('data: {}\n\n');
  assert.deepEqual(events, ['connected', 'policy_updated', 'remark_updated']);
});

test('demoted administrators are returned to sign-in on an admin API forbidden response', async () => {
  let revoked = false;
  mock.method(globalThis, 'fetch', async () => new Response('{"error":"Admin required"}', { status: 403 }));
  await assert.rejects(createApi('demoted', () => { revoked = true; })('/api/admin/overview'), ApiError);
  assert.equal(revoked, true);
});
