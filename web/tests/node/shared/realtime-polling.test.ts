import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { focusManager, onlineManager, QueryClient, QueryObserver } from '@tanstack/react-query';

import { testServer } from '../vite.ts';

const scope = 'b'.repeat(43);

async function loadModules(t: TestContext) {
  const vite = await testServer(t);
  const api = await vite.ssrLoadModule('/src/lib/api.ts') as typeof import('#src/lib/api.ts');
  const polling = await vite.ssrLoadModule('/src/hooks/use-polling-query.ts') as typeof import('#src/hooks/use-polling-query.ts');
  const realtime = await vite.ssrLoadModule('/src/components/session/realtime-bridge.tsx') as typeof import('#src/components/session/realtime-bridge.tsx');
  const timestamp = await vite.ssrLoadModule('/src/components/indicators/timestamp.tsx') as typeof import('#src/components/indicators/timestamp.tsx');
  api.bindConsoleScope({ authScope: scope, authMode: 'proxy_header', authMethod: 'proxy_header' });
  return { api, polling, realtime, timestamp };
}

test('polling queries issue active mount and manual reads while marking scheduled polls X-Console-Passive: 1', async t => {
  const { api, polling } = await loadModules(t);
  const requests: { url: string; passive: boolean }[] = [];
  let version = 0;

  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const headers = new Headers(init?.headers);
    requests.push({
      url: String(url),
      passive: headers.get('X-Console-Passive') === '1',
    });
    version++;
    return Response.json({ version });
  });

  focusManager.setFocused(true);
  onlineManager.setOnline(true);
  t.after(() => {
    focusManager.setFocused(undefined);
    onlineManager.setOnline(true);
  });

  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const queryKey = ['devices'] as const;
  const observer = new QueryObserver(client, {
    queryKey,
    queryFn: ({ signal }) => api.apiGet<{ version: number }>('/api/devices', signal),
    staleTime: 0,
  });
  const unsubscribe = observer.subscribe(() => {});
  t.after(() => {
    unsubscribe();
    client.clear();
  });

  // Wait for active mount read to complete.
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(requests, [{ url: '/api/devices', passive: false }]);
  assert.deepEqual(client.getQueryData(queryKey), { version: 1 });

  // Scheduled background poll attaches X-Console-Passive: 1 without ?passive=1 in URL.
  polling.pollPassively(client, queryKey);
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(requests, [
    { url: '/api/devices', passive: false },
    { url: '/api/devices', passive: true },
  ]);
  assert.deepEqual(client.getQueryData(queryKey), { version: 2 });

  // Hidden/unfocused tabs skip scheduled polls completely.
  focusManager.setFocused(false);
  polling.pollPassively(client, queryKey);
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(requests.length, 2);
  focusManager.setFocused(true);

  // Manual refresh omits X-Console-Passive so builtin sessions renew last_seen_at.
  await polling.refreshPollingQuery<{ version: number }>(client, queryKey, '/api/devices');
  assert.deepEqual(requests, [
    { url: '/api/devices', passive: false },
    { url: '/api/devices', passive: true },
    { url: '/api/devices', passive: false },
  ]);
  assert.deepEqual(client.getQueryData(queryKey), { version: 3 });
});

test('refreshPollingQuery survives concurrent poll start without dropping results, while yielding to newer committed SSE data', async t => {
  const { api, polling } = await loadModules(t);
  focusManager.setFocused(true);
  onlineManager.setOnline(true);
  t.after(() => focusManager.setFocused(undefined));

  const manualGate = Promise.withResolvers<Response>();
  const pollGate = Promise.withResolvers<Response>();
  let callIndex = 0;

  t.mock.method(globalThis, 'fetch', async (_url, init) => {
    const passive = new Headers(init?.headers).get('X-Console-Passive') === '1';
    callIndex++;
    if (callIndex === 1) return Response.json({ tag: 'initial' });
    if (!passive && callIndex === 2) return manualGate.promise;
    if (passive && callIndex === 3) return pollGate.promise;
    if (!passive && callIndex === 4) return manualGate.promise;
    return Response.json({ tag: `call-${callIndex}` });
  });

  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const queryKey = ['devices'] as const;
  const observer = new QueryObserver(client, {
    queryKey,
    queryFn: ({ signal }) => api.apiGet<{ tag: string }>('/api/devices', signal),
    staleTime: 0,
  });
  const unsubscribe = observer.subscribe(() => {});
  t.after(() => {
    pollGate.resolve(Response.json({ tag: 'cleanup' }));
    unsubscribe();
    client.clear();
  });

  await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(client.getQueryData(queryKey), { tag: 'initial' });
  const initialStateRef = client.getQueryState(queryKey);

  // Race 1: Manual refresh starts, then a scheduled poll starts while manual refresh is in flight
  // (replacing query.state object reference with fetchStatus: 'fetching' and then failing).
  const manualPromise = polling.refreshPollingQuery<{ tag: string }>(client, queryKey, '/api/devices');
  await new Promise(resolve => setTimeout(resolve, 5));

  polling.pollPassively(client, queryKey);
  await new Promise(resolve => setTimeout(resolve, 5));
  assert.notEqual(client.getQueryState(queryKey), initialStateRef, 'Starting a poll replaces QueryState reference');
  assert.equal(client.getQueryState(queryKey)?.fetchStatus, 'fetching');

  // Even if the concurrent background poll fails, the manual refresh result must NOT be dropped.
  pollGate.resolve(new Response(JSON.stringify({ code: 'devices_unavailable' }), {
    status: 503,
    headers: { 'Content-Type': 'application/problem+json' },
  }));
  await new Promise(resolve => setTimeout(resolve, 5));

  manualGate.resolve(Response.json({ tag: 'manual-fresh' }));
  await manualPromise;
  assert.deepEqual(client.getQueryData(queryKey), { tag: 'manual-fresh' });

  // Race 2: A second manual refresh starts, and an SSE update commits newer data before manual finishes.
  const lateManualGate = Promise.withResolvers<Response>();
  t.mock.method(globalThis, 'fetch', async () => lateManualGate.promise);

  const lateManual = polling.refreshPollingQuery<{ tag: string }>(client, queryKey, '/api/devices');
  await new Promise(resolve => setTimeout(resolve, 5));

  // Newer SSE/write commits even within the same millisecond tick.
  client.setQueryData(queryKey, { tag: 'sse-newer' });
  lateManualGate.resolve(Response.json({ tag: 'stale-manual' }));
  await lateManual;

  assert.deepEqual(client.getQueryData(queryKey), { tag: 'sse-newer' });

  // Race 3: A concurrent passive poll starts while a manual refresh is in flight and resolves AFTER
  // the manual refresh committed; the slower passive poll must be cancelled and must not overwrite manual data.
  const thirdManualGate = Promise.withResolvers<Response>();
  const slowPollGate = Promise.withResolvers<Response>();
  t.mock.method(globalThis, 'fetch', async (_url, init) => {
    const passive = new Headers(init?.headers).get('X-Console-Passive') === '1';
    return passive ? slowPollGate.promise : thirdManualGate.promise;
  });

  const thirdManual = polling.refreshPollingQuery<{ tag: string }>(client, queryKey, '/api/devices');
  await new Promise(resolve => setTimeout(resolve, 5));
  polling.pollPassively(client, queryKey);
  await new Promise(resolve => setTimeout(resolve, 5));

  thirdManualGate.resolve(Response.json({ tag: 'manual-authoritative' }));
  await thirdManual;
  assert.deepEqual(client.getQueryData(queryKey), { tag: 'manual-authoritative' });

  slowPollGate.resolve(Response.json({ tag: 'stale-slow-poll' }));
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.deepEqual(client.getQueryData(queryKey), { tag: 'manual-authoritative' });
});

test('initial SSE ready skips sub-second fresh and in-flight mount queries unless session summary diverged', async t => {
  const { realtime } = await loadModules(t);
  const now = 1_700_000_000_500;

  // Fresh query fetched 11ms ago -> skipped on initial ready.
  assert.equal(
    realtime.shouldSkipInitialReadyRefresh(
      { state: { status: 'success', fetchStatus: 'idle', dataUpdatedAt: now - 11 } } as never,
      now,
    ),
    true,
  );

  // Initial mount fetch still in flight (dataUpdatedAt === 0 && fetching) -> skipped so it isn't double-queued.
  assert.equal(
    realtime.shouldSkipInitialReadyRefresh(
      { state: { status: 'pending', fetchStatus: 'fetching', dataUpdatedAt: 0 } } as never,
      now,
    ),
    true,
  );

  // Query older than READY_FRESH_MS (e.g. 1.5s old) -> must NOT be skipped.
  assert.equal(
    realtime.shouldSkipInitialReadyRefresh(
      { state: { status: 'success', fetchStatus: 'idle', dataUpdatedAt: now - 1_500 } } as never,
      now,
    ),
    false,
  );

  const cachedSession = {
    authScope: scope,
    userId: 'u1',
    username: 'alice',
    displayName: 'Alice',
    role: 'admin' as const,
    authMode: 'proxy_header' as const,
    authMethod: 'proxy_header',
    hasPassword: false,
    canLogout: false,
    pendingApprovalCount: 0,
    sudoUntil: null,
    devices: [
      { id: 'workstation', online: true },
      { id: 'nas', online: true },
    ],
  };

  assert.equal(
    realtime.sessionSummaryChanged(cachedSession, {
      authScope: scope,
      pendingApprovalCount: 0,
      sudoUntil: null,
      devices: [
        { id: 'workstation', online: true },
        { id: 'nas', online: true },
      ],
    }),
    false,
  );

  assert.equal(
    realtime.sessionSummaryChanged(cachedSession, {
      authScope: scope,
      pendingApprovalCount: 1,
      sudoUntil: null,
      devices: cachedSession.devices,
    }),
    true,
  );

  assert.equal(
    realtime.sessionSummaryChanged(cachedSession, {
      authScope: scope,
      pendingApprovalCount: 0,
      sudoUntil: null,
      devices: [
        { id: 'workstation', online: true },
        { id: 'nas', online: false },
      ],
    }),
    true,
  );
});

test('createClock recalculates snapshot immediately on visibilitychange -> visible and window focus', async t => {
  const { timestamp } = await loadModules(t);
  let currentNow = 1_000;
  let visibilityState: DocumentVisibilityState = 'visible';
  const docListeners = new Map<string, Set<EventListener>>();
  const winListeners = new Map<string, Set<EventListener>>();

  const doc = {
    get visibilityState() {
      return visibilityState;
    },
    addEventListener(type: string, fn: EventListenerOrEventListenerObject) {
      if (!docListeners.has(type)) docListeners.set(type, new Set());
      docListeners.get(type)!.add(fn as EventListener);
    },
    removeEventListener(type: string, fn: EventListenerOrEventListenerObject) {
      docListeners.get(type)?.delete(fn as EventListener);
    },
  };
  const win = {
    addEventListener(type: string, fn: EventListenerOrEventListenerObject) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type)!.add(fn as EventListener);
    },
    removeEventListener(type: string, fn: EventListenerOrEventListenerObject) {
      winListeners.get(type)?.delete(fn as EventListener);
    },
  };

  const clock = timestamp.createClock(60_000, {
    now: () => currentNow,
    doc,
    win,
  });

  let ticks = 0;
  const unsubscribe = clock.subscribe(() => { ticks++; });
  t.after(unsubscribe);

  assert.equal(clock.snapshot(), 1_000);

  // Tab enters background sleep for 5 minutes.
  visibilityState = 'hidden';
  docListeners.get('visibilitychange')?.forEach(fn => fn(new Event('visibilitychange')));
  currentNow = 301_000;
  assert.equal(clock.snapshot(), 1_000);
  assert.equal(ticks, 0);

  // Tab returns to foreground -> immediate synchronous recalculation without waiting 60s.
  visibilityState = 'visible';
  docListeners.get('visibilitychange')?.forEach(fn => fn(new Event('visibilitychange')));
  assert.equal(clock.snapshot(), 301_000);
  assert.equal(ticks, 1);

  // Multi-window focus resume -> immediate synchronous recalculation.
  currentNow = 345_000;
  winListeners.get('focus')?.forEach(fn => fn(new Event('focus')));
  assert.equal(clock.snapshot(), 345_000);
  assert.equal(ticks, 2);
});
