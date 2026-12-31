import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { InfiniteQueryObserver, QueryClient } from '@tanstack/react-query';

import { testServer } from '../vite.ts';

const scope = 'a'.repeat(43);

async function consoleAPI(t: TestContext) {
  const vite = await testServer(t);
  const api = await vite.ssrLoadModule('/src/lib/api.ts') as typeof import('#src/lib/api.ts');
  api.bindConsoleScope({ authScope: scope, authMode: 'proxy_header', authMethod: 'proxy_header' });
  return api;
}

function problem(status: number, code: string, details = {}) {
  return new Response(JSON.stringify({ code, ...details }), {
    status,
    headers: { 'Content-Type': 'application/problem+json' },
  });
}

test('SSE refreshes stay passive across pages and retries without affecting manual reads', async t => {
  const api = await consoleAPI(t);
  const reads: [string, boolean][] = [];
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    reads.push([path, new Headers(init?.headers).get('X-Console-Passive') === '1']);
    if (reads.length === 1) return problem(503, 'unavailable');
    return Response.json({ jobs: [] });
  });
  const client = new QueryClient();
  const queryKey = ['jobs'];
  const observer = new InfiniteQueryObserver(client, {
    queryKey, initialPageParam: 1, getNextPageParam: (_, pages) => pages.length + 1,
    queryFn: ({ signal, pageParam }) => api.apiGet(`/api/jobs?cursor=${pageParam}`, signal),
    initialData: { pages: [{}, {}], pageParams: [1, 2] },
    staleTime: Infinity, retry: 1, retryDelay: 0,
  });
  const unsubscribe = observer.subscribe(() => {});
  t.after(() => { unsubscribe(); client.clear(); });

  const automatic = api.refreshPassively(() => client.invalidateQueries({ queryKey }, { cancelRefetch: false }));
  await api.apiGet('/api/session', new AbortController().signal);
  await automatic;
  await observer.refetch();
  assert.deepEqual(reads, [
    ['/api/jobs?cursor=1', true], ['/api/session', false],
    ['/api/jobs?cursor=1', true], ['/api/jobs?cursor=2', true],
    ['/api/jobs?cursor=1', false], ['/api/jobs?cursor=2', false],
  ]);
});

test('automatically confirmed requests retain their starting scope', async t => {
  const api = await consoleAPI(t);
  api.setReauthHandler(async () => 'proxy');
  const fetch = t.mock.method(globalThis, 'fetch', async (url, init) => {
    const headers = new Headers(init?.headers);
    assert.equal(url, '/api/tokens');
    assert.equal(headers.get('X-Console-Auth-Scope'), scope);
    assert.equal(init?.body, '{"name":"test-token"}');
    if (headers.has('X-Console-Reauth-Confirm')) {
      return problem(409, 'auth_scope_changed');
    }
    return problem(403, 'reauth_required', { reauth: { mode: 'proxy_header' } });
  });

  await assert.rejects(api.apiPost('/api/tokens', { name: 'test-token' }), { code: 'auth_scope_changed' });
  assert.equal(fetch.mock.callCount(), 2);
  assert.equal(api.consoleScopeSignal.aborted, true);
});

test('closing the session cancels a pending reauthentication retry', async t => {
  const api = await consoleAPI(t);
  const opened = Promise.withResolvers<void>();
  const confirmed = Promise.withResolvers<'retry'>();
  api.setReauthHandler(() => {
    opened.resolve();
    return confirmed.promise;
  });
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    problem(403, 'reauth_required', { reauth: { mode: 'builtin', hasPassword: true } }));

  const result = api.apiPost('/api/tokens');
  await opened.promise;
  api.closeConsoleScope('changed');
  confirmed.resolve('retry');

  await assert.rejects(result, err => err === 'changed');
  assert.equal(fetch.mock.callCount(), 1);
});

test('reauthentication only retries a reviewed target that is still current', async t => {
  const api = await consoleAPI(t);
  let generation = 'first';
  const writes: string[] = [];
  t.mock.method(globalThis, 'fetch', async (_url, init) => {
    writes.push(new Headers(init.headers).get('If-Match')!);
    return writes.length < 3
      ? problem(403, 'reauth_required', { reauth: { mode: 'builtin', hasPassword: true } })
      : Response.json({ ok: true });
  });
  api.setReauthHandler(async () => {
    generation = 'second';
    return 'retry';
  });
  const remove = (reviewed: string) => api.apiDelete('/api/devices/test', {
    ifMatch: reviewed, beforeRetry: () => generation === reviewed,
  });
  await assert.rejects(remove('first'), api.ReauthCancelledError);
  assert.deepEqual(writes, ['first']);
  await remove('second');
  assert.deepEqual(writes, ['first', 'second', 'second']);
});

test('scope closure during a target refresh prevents a reauthenticated write', async t => {
  const api = await consoleAPI(t);
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    problem(403, 'reauth_required', { reauth: { mode: 'proxy_header' } }));
  api.setReauthHandler(async () => 'proxy');
  const refreshing = Promise.withResolvers<void>();
  const checked = Promise.withResolvers<boolean>();
  const request = api.apiPost('/api/account/tokens/revoke-all', {}, {
    beforeRetry: () => { refreshing.resolve(); return checked.promise; },
  });
  await refreshing.promise;
  api.closeConsoleScope('changed');
  checked.resolve(true);
  await assert.rejects(request, err => err === 'changed');
  assert.equal(fetch.mock.callCount(), 1);
});

test('a late read cannot return data after scope closure', async t => {
  const api = await consoleAPI(t);
  const requested = Promise.withResolvers<void>();
  const reply = Promise.withResolvers<Response>();
  t.mock.method(globalThis, 'fetch', () => {
    requested.resolve();
    return reply.promise;
  });

  const read = api.apiGet('/api/devices');
  await requested.promise;
  api.closeConsoleScope('changed');
  reply.resolve(Response.json({ items: ['old-device'] }));

  await assert.rejects(read, err => err === 'changed');
});

test('a forbidden session probe is terminal while a forbidden resource is not', async t => {
  const api = await consoleAPI(t);
  const fetch = t.mock.method(globalThis, 'fetch', async url => {
    assert.ok(url === '/api/admin/users' || url === '/api/session/probe');
    return problem(403, 'forbidden');
  });
  const signal = new AbortController().signal;

  await assert.rejects(api.apiGet('/api/admin/users'), { code: 'forbidden' });
  assert.equal(api.consoleScopeSignal.aborted, false);
  await assert.rejects(api.probeConsoleSession(signal), { code: 'forbidden' });
  await assert.rejects(api.probeConsoleSession(signal), err => err === 'revoked');
  assert.equal(fetch.mock.callCount(), 2);
});

test('an explicit sign-out retains its login destination if revocation arrives first', async t => {
  const api = await consoleAPI(t);
  const reply = Promise.withResolvers<void>();
  const finished = api.signOutAfter(() => reply.promise);
  api.closeConsoleScope('revoked');
  reply.resolve();

  await finished;
  assert.equal(api.consoleScopeSignal.reason, 'logout');
});

test('an upstream sign-in redirect ends the session probe without following it', async t => {
  const api = await consoleAPI(t);
  const redirect = Object.defineProperty(new Response(), 'type', { value: 'opaqueredirect' });
  const fetch = t.mock.method(globalThis, 'fetch', async (path, options) => {
    assert.equal(path, '/api/session/probe');
    assert.equal(options.redirect, 'manual');
    return redirect;
  });

  await assert.rejects(api.probeConsoleSession(new AbortController().signal), { status: 401 });
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(api.consoleScopeSignal.reason, 'revoked');
});

test('cancelling reauthentication throws ReauthCancelledError without replaying the write', async t => {
  const api = await consoleAPI(t);
  api.setReauthHandler(async () => 'cancel');
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    problem(403, 'reauth_required', { reauth: { mode: 'proxy_header' } }));

  await assert.rejects(
    api.apiPost('/api/tokens', { name: 'cancelled-token' }),
    err => api.isReauthCancelled(err),
  );
  assert.equal(fetch.mock.callCount(), 1);
});

test('an absent or inconsistent sign-in mode cannot select proxy authentication', async t => {
  const api = await consoleAPI(t);
  for (const auth of [
    { authMethod: 'proxy_header' },
    { authMode: 'builtin', authMethod: 'proxy_header' },
    { authMode: 'proxy_header', authMethod: 'oidc' },
  ]) {
    const response = await Response.json({ authScope: scope, ...auth }).json();
    assert.throws(() => api.bindConsoleScope(response), { code: 'invalid_response' });
    assert.equal(api.consoleScopeSignal.reason, 'changed');
  }
});

test('explicitly confirmed writes attach X-Console-Reauth-Confirm directly only in proxy_header mode', async t => {
  const api = await consoleAPI(t);
  let reauthPrompts = 0;
  api.setReauthHandler(async () => {
    reauthPrompts++;
    return 'proxy';
  });
  const seenConfirmHeaders: (string | null)[] = [];
  t.mock.method(globalThis, 'fetch', async (_url, init) => {
    const headers = new Headers(init?.headers);
    seenConfirmHeaders.push(headers.get('X-Console-Reauth-Confirm'));
    return Response.json({ ok: true });
  });

  api.bindConsoleScope({ authScope: scope, authMode: 'proxy_header', authMethod: 'proxy_header' });
  await api.apiPost('/api/tokens/t1/rotate', {}, { userConfirmed: true });
  await api.apiPost('/api/tokens', { name: 'direct-write' });

  api.bindConsoleScope({ authScope: scope, authMode: 'builtin', authMethod: 'password' });
  await api.apiPost('/api/tokens/t1/rotate', {}, { userConfirmed: true });

  assert.deepEqual(seenConfirmHeaders, ['1', null, null]);
  assert.equal(reauthPrompts, 0);
});

test('apiGetBlob parses RFC 9457 problem payloads and returns binary blobs on success', async t => {
  const api = await consoleAPI(t);
  let succeed = false;
  t.mock.method(globalThis, 'fetch', async () => {
    if (!succeed) return problem(503, 'agent_installer_unavailable');
    return new Response('#!/usr/bin/env bash\necho ok\n', {
      status: 200,
      headers: { 'Content-Type': 'application/octet-stream' },
    });
  });

  await assert.rejects(api.apiGetBlob('/api/agent/installers/linux'), {
    status: 503,
    code: 'agent_installer_unavailable',
  });
  succeed = true;
  const blob = await api.apiGetBlob('/api/agent/installers/linux');
  assert.equal(await blob.text(), '#!/usr/bin/env bash\necho ok\n');
});

test('probeConsoleSession reports X-Console-Event-Stream-Limit status without advancing state', async t => {
  const api = await consoleAPI(t);
  let limited = false;
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    assert.equal(path, '/api/session/probe');
    assert.equal(new Headers(init?.headers).get('X-Console-Auth-Scope'), scope);
    return new Response(null, {
      status: 204,
      headers: limited ? { 'X-Console-Event-Stream-Limit': '1' } : {},
    });
  });

  const first = await api.probeConsoleSession(new AbortController().signal);
  assert.deepEqual(first, { eventStreamLimit: false });
  limited = true;
  const second = await api.probeConsoleSession(new AbortController().signal);
  assert.deepEqual(second, { eventStreamLimit: true });
});

test('setWriteBroadcaster notifies only after committed mutating writes', async t => {
  const api = await consoleAPI(t);
  const broadcasts: string[] = [];
  api.setWriteBroadcaster(s => broadcasts.push(s));
  t.after(() => api.setWriteBroadcaster(undefined));

  t.mock.method(globalThis, 'fetch', async () => Response.json({ ok: true }));

  await api.apiGet('/api/devices');
  await api.apiPost('/api/updates/compatible-versions', { devices: ['pc'] }, { broadcast: false });
  await api.apiPost('/api/devices/pc/config/check', {}, { broadcast: false });
  await api.apiPost('/api/devices/pc/output-redaction/preview', { sample: 'x' }, { broadcast: false });
  await api.apiPost('/api/token-secrets/k1/claim', {}, { broadcast: false });
  await api.apiPost('/api/device-secrets/k1/claim', {}, { broadcast: false });
  await api.apiPost('/api/admin/oidc-providers/example/test', {}, { broadcast: false });
  await api.apiPost('/api/account/approval-upstreams/test', {}, { broadcast: false });
  await api.apiPost('/api/admin/settings/preview-redaction', {}, { broadcast: false });
  await api.apiPost('/api/devices/pc/config/strip-unsupported', {}, { broadcast: false });
  assert.deepEqual(broadcasts, []);

  // Reauth retry must preserve broadcast: false.
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    calls++;
    if (calls === 1) {
      return new Response(JSON.stringify({ code: 'reauth_required', reauth: { mode: 'proxy_header' } }), {
        status: 403,
        headers: { 'Content-Type': 'application/problem+json' },
      });
    }
    return Response.json({ ok: true });
  });
  api.setReauthHandler(async () => 'proxy');
  t.after(() => api.setReauthHandler(undefined));
  await api.apiPost('/api/account/approval-upstreams/test', {}, { broadcast: false });
  assert.equal(calls, 2);
  assert.deepEqual(broadcasts, []);

  t.mock.method(globalThis, 'fetch', async () => Response.json({ ok: true }));
  await api.apiPut('/api/context', { text: 'global rules' });
  await api.apiPatch('/api/devices/pc', { description: 'updated' });
  await api.apiDelete('/api/admin/oidc-providers/test');
  await api.apiPut('/api/policies/check', {});
  await api.apiPost('/api/account/reauth/oidc/preview', {});
  assert.deepEqual(broadcasts, Array(5).fill(scope));

  api.setWriteBroadcaster(() => { throw new Error('channel closed'); });
  assert.deepEqual(await api.apiPost('/api/tokens', {}), { ok: true });
});
